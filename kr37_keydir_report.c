#include "kr37_keydir_report.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <curl/curl.h>

// =========================================================
// 내부 유틸 / curl 콜백
// =========================================================

typedef struct {
    char *data;
    size_t size;
} Memory;

static size_t write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    Memory *mem = (Memory *)userp;

    char *ptr = realloc(mem->data, mem->size + realsize + 1);
    if (!ptr) return 0;

    mem->data = ptr;
    memcpy(&(mem->data[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->data[mem->size] = '\0';
    return realsize;
}

static int is_regular_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode);
}

static int is_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode);
}

// =========================================================
// hex / filename 파싱 유틸
// =========================================================

static int looks_like_hex(const char *s) {
    if (!s || !*s) return 0;
    for (const char *p=s; *p; p++) {
        if (!isxdigit((unsigned char)*p)) return 0;
    }
    return 1;
}

static int hex_to_int(const char *hex) {
    if (!looks_like_hex(hex)) return -1;
    char *end=NULL;
    long v = strtol(hex, &end, 16);
    if (!end || *end!='\0') return -1;
    if (v < 0 || v > 0x7fffffffL) return -1;
    return (int)v;
}

// 파일명 규칙: "XXXXXXXX_YYY"
// '_' 앞 XXXXXXXX 가 snum(시리얼), hex -> int
static int parse_snum_from_filename(const char *name) {
    if (!name) return -1;

    const char *underscore = strchr(name, '_');
    size_t len = underscore ? (size_t)(underscore - name) : strlen(name);
    if (len == 0 || len >= 128) return -1;

    char token[128];
    memcpy(token, name, len);
    token[len] = '\0';

    return hex_to_int(token);
}

static int snum_list_push(int **arr, size_t *count, int v) {
    size_t nc = *count + 1;
    int *na = (int *)realloc(*arr, nc * sizeof(int));
    if (!na) return -1;
    na[*count] = v;
    *arr = na;
    *count = nc;
    return 0;
}

static int payloads_push(KR37_KeySyncPayload **arr, size_t *count,
                         const KR37_KeySyncPayload *p) {
    size_t nc = *count + 1;
    KR37_KeySyncPayload *na =
        (KR37_KeySyncPayload *)realloc(*arr, nc * sizeof(KR37_KeySyncPayload));
    if (!na) return -1;
    na[*count] = *p; // shallow copy ok
    *arr = na;
    *count = nc;
    return 0;
}

// =========================================================
// 서버 전송(JSON POST) - 기존 함수 재사용
// =========================================================

int KR37_KeyReport_SendJson(const KR37_KeyReportCtx *ctx,
                            const char *json_body,
                            long *out_http_code,
                            char **out_response)
{
    if (!ctx || !ctx->server_url || !json_body) return -1;

    CURL *curl = NULL;
    CURLcode res;

    Memory chunk = {0};
    chunk.data = malloc(1);
    chunk.size = 0;

    curl_global_init(CURL_GLOBAL_DEFAULT);
    curl = curl_easy_init();
    if (!curl) {
        free(chunk.data);
        return -2;
    }

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, "Accept: application/json");

    if (ctx->auth_token && ctx->auth_token[0] != '\0') {
        headers = curl_slist_append(headers, ctx->auth_token);
    }

    curl_easy_setopt(curl, CURLOPT_URL, ctx->server_url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(json_body));

    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&chunk);

    curl_easy_setopt(curl, CURLOPT_TIMEOUT, ctx->timeout_sec > 0 ? ctx->timeout_sec : 10L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);

    res = curl_easy_perform(curl);

    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    if (out_http_code) *out_http_code = http_code;

    if (res != CURLE_OK) {
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        curl_global_cleanup();
        free(chunk.data);
        return -3;
    }

    if (out_response) {
        *out_response = chunk.data; // caller free
    } else {
        free(chunk.data);
    }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    return 0;
}

// =========================================================
// 트리 스캔 + int JSON 리포트
// root/<etcs_hex>/<device_hex>/<snumfiles...>
// =========================================================

int KR37_KeyTree_Scan(const char *root_dir,
                      KR37_KeySyncPayload **out_payloads,
                      size_t *out_count,
                      int *out_etcs_type,
                      int *out_etcs_id)
{
    if (!root_dir || !out_payloads || !out_count ||
        !out_etcs_type || !out_etcs_id) return -1;

    *out_payloads = NULL;
    *out_count = 0;
    *out_etcs_type = 0;
    *out_etcs_id   = 0;

    DIR *root = opendir(root_dir);
    if (!root) return -2;

    // 1) root 아래에서 my 폴더 찾기 (hex dir 1개)
    char my_name[64] = {0};
    char my_path[512] = {0};

    struct dirent *e_my;
    while ((e_my = readdir(root)) != NULL) {
        const char *name = e_my->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;

        char tmp[512];
        snprintf(tmp, sizeof(tmp), "%s/%s", root_dir, name);
        if (!is_dir(tmp)) continue;

        // myEtcsHex는 8자리 hex
        if (strlen(name) == 8 && looks_like_hex(name)) {
            strncpy(my_name, name, sizeof(my_name)-1);
            strncpy(my_path, tmp, sizeof(my_path)-1);
            break;
        }
    }
    closedir(root);

    if (my_path[0] == '\0') return -3;

    // 2) myEtcsHex => etcsType / etcsId 추출
    if (parse_my_etcs(my_name, out_etcs_type, out_etcs_id) != 0) {
        return -4;
    }

    // 3) my 폴더 안 peer 폴더 순회
    DIR *my_dir = opendir(my_path);
    if (!my_dir) return -5;

    struct dirent *e_peer;
    while ((e_peer = readdir(my_dir)) != NULL) {
        const char *peer_name = e_peer->d_name;
        if (strcmp(peer_name, ".") == 0 || strcmp(peer_name, "..") == 0) continue;

        char peer_path[512];
        snprintf(peer_path, sizeof(peer_path), "%s/%s", my_path, peer_name);
        if (!is_dir(peer_path)) continue;

        // peer 폴더명도 hex일 가능성이 높지만, 이제 값으로 쓰진 않음.
        DIR *peer_dir = opendir(peer_path);
        if (!peer_dir) continue;

        int *snums = NULL;
        size_t snum_count = 0;

        struct dirent *e_file;
        while ((e_file = readdir(peer_dir)) != NULL) {
            const char *fname = e_file->d_name;
            if (strcmp(fname, ".") == 0 || strcmp(fname, "..") == 0) continue;

            char fpath[512];
            int n = snprintf(fpath, sizeof(fpath), "%s/%s", peer_path, fname);
            if (n < 0 || (size_t)n >= sizeof(fpath)) continue;

            if (!is_regular_file(fpath)) continue;

            int snum = parse_snum_from_filename(fname); // 앞 토큰 hex->int
            if (snum < 0) continue;

            if (snum_list_push(&snums, &snum_count, snum) != 0) {
                free(snums);
                snums = NULL;
                snum_count = 0;
                break;
            }
        }
        closedir(peer_dir);

        if (snum_count > 0) {
            KR37_KeySyncPayload p;
            p.snum_list  = snums;
            p.snum_count = snum_count;

            if (payloads_push(out_payloads, out_count, &p) != 0) {
                free(snums);
            }
        } else {
            free(snums);
        }
    }

    closedir(my_dir);
    return 0;
}


void KR37_KeyTree_FreePayloads(KR37_KeySyncPayload *payloads, size_t count)
{
    if (!payloads) return;
    for (size_t i = 0; i < count; i++) {
        free(payloads[i].snum_list);
    }
    free(payloads);
}

char* KR37_KeySyncPayload_ToJson(const KR37_KeyReportCtx *ctx,
                                 int etcs_type,
                                 int etcs_id,
                                 const KR37_KeySyncPayload *p)
{
    if (!ctx || !p || !p->snum_list) return NULL;

    size_t list_len = 2;
    for (size_t i=0;i<p->snum_count;i++) list_len += 12;

    char *list_json = malloc(list_len+1);
    if (!list_json) return NULL;

    char *q=list_json;
    *q++='[';
    for(size_t i=0;i<p->snum_count;i++){
        if(i>0)*q++=',';
        q+=sprintf(q,"%d",p->snum_list[i]);
    }
    *q++=']'; *q='\0';

    size_t body_len=strlen(list_json)+160;
    char *body=malloc(body_len);
    if(!body){ free(list_json); return NULL; }

    snprintf(body, body_len,
        "{"
        "\"etcs_type\":%d,"
        "\"etcs_id\":%d,"
        "\"unit\":%d,"
        "\"snumList\":%s"
        "}",
        etcs_type,
        etcs_id,
        ctx->unit,
        list_json
    );

    free(list_json);
    return body;
}


int KR37_KeyTree_ScanAndReport(const char *root_dir, const KR37_KeyReportCtx *ctx)
{
    KR37_KeySyncPayload *payloads = NULL;
    size_t count = 0;
    int etcs_type = 0, etcs_id = 0;

    int rc = KR37_KeyTree_Scan(root_dir, &payloads, &count, &etcs_type, &etcs_id);
    if (rc != 0) return rc;

    for (size_t i = 0; i < count; i++) {
        char *json_body = KR37_KeySyncPayload_ToJson(ctx, etcs_type, etcs_id, &payloads[i]);
        if (!json_body) continue;

        printf("\n--- JSON to send (%zu/%zu) ---\n%s\n", i+1, count, json_body);

        long http_code = 0;
        char *response = NULL;

        int sc = KR37_KeyReport_SendJson(ctx, json_body, &http_code, &response);
        if (sc != 0) {
            fprintf(stderr, "Send failed etcs_type=%d etcs_id=%d unit=%d rc=%d\n",
                    etcs_type, etcs_id, ctx->unit, sc);
        } else {
            printf("Sent etcs_type=%d etcs_id=%d unit=%d HTTP=%ld\n",
                   etcs_type, etcs_id, ctx->unit, http_code);
            if (response) {
                printf("Response: %s\n", response);
                free(response);
            }
        }

        free(json_body);
    }

    KR37_KeyTree_FreePayloads(payloads, count);
    return 0;
}

int parse_my_etcs(const char *my_hex, int *out_type, int *out_id)
{
    if (!my_hex || strlen(my_hex) != 8 || !out_type || !out_id) return -1;
    if (!looks_like_hex(my_hex)) return -1;

    char type_hex[3] = { my_hex[0], my_hex[1], '\0' };        // "01"
    char id_hex[7]   = {0};
    memcpy(id_hex, my_hex + 2, 6); id_hex[6] = '\0';         // "DDC027"

    int t = hex_to_int(type_hex);
    int i = hex_to_int(id_hex);
    if (t < 0 || i < 0) return -1;

    *out_type = t;
    *out_id   = i;
    return 0;
}
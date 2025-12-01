#ifndef KR37_KEYDIR_REPORTER_H
#define KR37_KEYDIR_REPORTER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// =========================================================
// 1) API 서버 전송 컨텍스트
// =========================================================

/** 서버 전송 컨텍스트 */
typedef struct
{
    const char *server_url;   // POST할 API 주소
    int         unit;
    const char *auth_token;   // "Authorization: Bearer xxx" 또는 NULL
    long        timeout_sec;  // 요청 타임아웃
} KR37_KeyReportCtx;

/** JSON을 서버에 POST (libcurl 사용) */
int KR37_KeyReport_SendJson(const KR37_KeyReportCtx *ctx,
                            const char *json_body,
                            long *out_http_code,
                            char **out_response);


// =========================================================
// 2) KEY TREE(트리) 기반 타입 / API
//    root/<etcs_hex>/<device_hex>/<snumfiles...>
// =========================================================

/** 트리 스캔에서 만들어지는 payload(모두 int형) */
typedef struct
{
    int   *snum_list;     // 파일명 앞토큰(hex) -> int 배열
    size_t snum_count;
} KR37_KeySyncPayload;

/** 트리 스캔 */
int KR37_KeyTree_Scan(const char *root_dir,
                      KR37_KeySyncPayload **out_payloads,
                      size_t *out_count,
                      int *out_etcs_type,
                      int *out_etcs_id);

/** payload 배열 해제 */
void KR37_KeyTree_FreePayloads(KR37_KeySyncPayload *payloads, size_t count);

/** payload -> JSON 문자열 변환 (호출자가 free 해야 함) */
char* KR37_KeySyncPayload_ToJson(const KR37_KeyReportCtx *ctx,
                                 int etcs_type,
                                 int etcs_id,
                                 const KR37_KeySyncPayload *p);

/** 트리 전체 Scan -> 각 payload 전송 */
int KR37_KeyTree_ScanAndReport(const char *root_dir, const KR37_KeyReportCtx *ctx);


#ifdef __cplusplus
}
#endif

#endif // KR37_KEYDIR_REPORTER_H

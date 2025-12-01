#include "kr37_keydir_report.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    // 사용법: ./key_reporter <root_dir>
    if (argc < 2) {
        fprintf(stderr,
            "Usage: %s <root_dir>\n"
            "Example: %s /home/user/keys_root\n",
            argv[0], argv[0]);
        return 1;
    }

    const char *root_dir = argv[1];
    int unit_value = 1; // 고정값 예시

    KR37_KeyReportCtx ctx = {
        .server_url  = "http://192.168.21.46:8001/api/key/checkSync.do",
        .unit        = unit_value,   // <- device_num 대신 unit
        .auth_token  = NULL,
        .timeout_sec = 10
    };

    int rc = KR37_KeyTree_ScanAndReport(root_dir, &ctx);
    if (rc != 0) {
        fprintf(stderr, "KeyTree ScanAndReport failed rc=%d\n", rc);
        return 2;
    }
    return 0;
}

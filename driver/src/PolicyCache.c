/*
 * 规则缓存。
 *
 * M1 只有一条硬编码规则：卷内相对路径 \FileBellTest。
 * 所有卷上的同名目录都会被保护，M3 改为由用户态下发「卷 + 相对路径」。
 */

#include "FileBell.h"

static UNICODE_STRING gProtectedPaths[FILEBELL_MAX_PROTECTED_PATHS];
static ULONG gProtectedPathCount = 0;
static BOOLEAN gPolicyInitialized = FALSE;

NTSTATUS FileBellPolicyInitialize(VOID)
{
    if (gPolicyInitialized) {
        return STATUS_SUCCESS;
    }

    RtlZeroMemory(gProtectedPaths, sizeof(gProtectedPaths));
    RtlInitUnicodeString(&gProtectedPaths[0], FILEBELL_M1_PROTECTED_PATH);
    gProtectedPathCount = 1;
    gPolicyInitialized = TRUE;

    return STATUS_SUCCESS;
}

VOID FileBellPolicyUninitialize(VOID)
{
    RtlZeroMemory(gProtectedPaths, sizeof(gProtectedPaths));
    gProtectedPathCount = 0;
    gPolicyInitialized = FALSE;
}

FILEBELL_POLICY FileBellPolicyLookup(_In_ PFLT_FILE_NAME_INFORMATION NameInfo,
                                     _In_ ULONG CreateOptions)
{
    ULONG i;

    /*
     * 目录本身不拦截：避免 Explorer、索引器枚举目录时卡死。
     * 目录下的文件打开仍会进入下面的判断。
     */
    if (FlagOn(CreateOptions, FILE_DIRECTORY_FILE)) {
        return FILEBELL_POLICY_ALLOW;
    }

    if (!gPolicyInitialized || NameInfo == NULL) {
        return FILEBELL_POLICY_DENY;
    }

    for (i = 0; i < gProtectedPathCount; i++) {
        if (FileBellPathIsUnderPrefix(&NameInfo->ParentDir, &gProtectedPaths[i])) {
            return FILEBELL_POLICY_DENY;
        }
    }

    return FILEBELL_POLICY_ALLOW;
}

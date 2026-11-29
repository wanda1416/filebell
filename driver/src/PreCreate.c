/*
 * Create / Cleanup / Close 回调。
 *
 * M1：命中保护路径直接拒绝，不弹窗、不挂起。
 * M2：命中后进入 Cancel-Safe Queue，等待用户态回复。
 */

#include "FileBell.h"

static NTSTATUS FileBellGetNameInfo(_In_ PFLT_CALLBACK_DATA Data,
                                    _Outptr_ PFLT_FILE_NAME_INFORMATION *NameInfo)
{
    NTSTATUS status;

    *NameInfo = NULL;

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        NameInfo);

    if (status == STATUS_FLT_NAME_CACHE_MISS) {
        status = FltGetFileNameInformation(
            Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP,
            NameInfo);
    }

    return status;
}

FLT_PREOP_CALLBACK_STATUS FileBellPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                            _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                            _Outptr_ PVOID *CompletionContext)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FILEBELL_POLICY policy;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    /*
     * 内核态请求（缓存管理器、分页 I/O、系统组件）不在这里拦截。
     * 用户态忽略名单在 M3 由用户态判断。
     */
    if (Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FileBellGetNameInfo(Data, &nameInfo);
    if (!NT_SUCCESS(status)) {
        /*
         * 拿不到名称就无法判断是否受保护。按 fail-closed 处理：
         * 拒绝并记录，绝不静默放行。
         */
        DbgPrint("FileBell: name query failed 0x%08X, denying\n", status);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        DbgPrint("FileBell: parse name failed 0x%08X, denying\n", status);
        FltReleaseFileNameInformation(nameInfo);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    policy = FileBellPolicyLookup(nameInfo, Data->Iopb->Parameters.Create.Options);

    FltReleaseFileNameInformation(nameInfo);

    if (policy != FILEBELL_POLICY_ALLOW) {
        DbgPrint("FileBell: denied create (pid=%lu, policy=%d)\n",
                 (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), (int)policy);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS FileBellPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    /* M2 在这里释放句柄级授权状态 */
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS FileBellPreClose(_Inout_ PFLT_CALLBACK_DATA Data,
                                           _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                           _Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    /* M2 在这里清理对象上下文 */
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

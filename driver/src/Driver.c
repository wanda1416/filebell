/*
 * FileBell Minifilter 入口（PROTECT-M2）。
 *
 * 职责：注册过滤器、初始化动态策略缓存与通信端口 \FileBellPort、启动过滤、卸载清理。
 */

#include "FileBell.h"

PFLT_FILTER gFileBellFilterHandle = NULL;

static NTSTATUS FileBellUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);

static const FLT_OPERATION_REGISTRATION gFileBellCallbacks[] = {
    { IRP_MJ_CREATE, 0, FileBellPreCreate, NULL },
    { IRP_MJ_SET_INFORMATION, 0, FileBellPreSetInfo, NULL },
    { IRP_MJ_CLEANUP, 0, FileBellPreCleanup, NULL },
    { IRP_MJ_CLOSE, 0, FileBellPreClose, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION gFileBellRegistration = {
    sizeof(FLT_REGISTRATION),       /* Size */
    FLT_REGISTRATION_VERSION,       /* Version */
    0,                              /* Flags */
    NULL,                           /* ContextRegistration */
    gFileBellCallbacks,             /* OperationRegistration */
    FileBellUnload,                 /* FilterUnloadCallback */
    NULL,                           /* InstanceSetupCallback */
    NULL,                           /* InstanceQueryTeardownCallback */
    NULL,                           /* InstanceTeardownStartCallback */
    NULL,                           /* InstanceTeardownCompleteCallback */
    NULL,                           /* GenerateFileNameCallback */
    NULL,                           /* NormalizeNameComponentCallback */
    NULL,                           /* NormalizeContextCleanupCallback */
    NULL,                           /* TransactionNotificationCallback */
    NULL,                           /* NormalizeNameComponentExCallback */
    NULL                            /* SectionNotificationCallback */
};

static NTSTATUS FileBellUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    /* 1) 先关端口唤醒并结束未决请求；2) 卸载过滤，确保在途回调全部返回；
       3) 此时才可安全释放端口锁与策略表。 */
    FileBellPortUninitialize();

    if (gFileBellFilterHandle != NULL) {
        FltUnregisterFilter(gFileBellFilterHandle);
        gFileBellFilterHandle = NULL;
    }

    FileBellPortCleanup();
    FileBellPolicyUninitialize();
    DbgPrint("FileBell: filter unloaded\n");
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject,
                     _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = FltRegisterFilter(DriverObject,
                               &gFileBellRegistration,
                               &gFileBellFilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FileBellPolicyInitialize();
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFileBellFilterHandle);
        gFileBellFilterHandle = NULL;
        return status;
    }

    status = FileBellPortInitialize(gFileBellFilterHandle);
    if (!NT_SUCCESS(status)) {
        FileBellPolicyUninitialize();
        FltUnregisterFilter(gFileBellFilterHandle);
        gFileBellFilterHandle = NULL;
        return status;
    }

    status = FltStartFiltering(gFileBellFilterHandle);
    if (!NT_SUCCESS(status)) {
        FileBellPortUninitialize();
        FileBellPolicyUninitialize();
        FltUnregisterFilter(gFileBellFilterHandle);
        gFileBellFilterHandle = NULL;
        return status;
    }

    DbgPrint("FileBell: filter started (PROTECT-M2, port=\\FileBellPort)\n");
    return STATUS_SUCCESS;
}

/*
 * FileBell Minifilter 入口（v3）。
 *
 * 职责：
 *   - 注册过滤器与 FLT_INSTANCE_CONTEXT（识别网络卷/跳过伪文件系统）；
 *   - 仅挂载 IRP_MJ_CREATE 与 IRP_MJ_SET_INFORMATION；
 *   - 初始化动态策略缓存与通信端口 \FileBellPort；
 *   - 严格有序卸载清理。
 */

#include "FileBell.h"

PFLT_FILTER gFileBellFilterHandle = NULL;

static NTSTATUS FileBellUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
static NTSTATUS FileBellInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                      _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                                      _In_ DEVICE_TYPE VolumeDeviceType,
                                      _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);
static NTSTATUS FileBellInstanceQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                              _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags);

static const FLT_CONTEXT_REGISTRATION gFileBellContexts[] = {
    {
        FLT_INSTANCE_CONTEXT,
        0,
        NULL,
        sizeof(FILEBELL_INSTANCE_CONTEXT),
        FILEBELL_POOL_TAG,
        NULL,
        NULL,
        NULL
    },
    { FLT_CONTEXT_END }
};

static const FLT_OPERATION_REGISTRATION gFileBellCallbacks[] = {
    { IRP_MJ_CREATE, 0, FileBellPreCreate, NULL },
    { IRP_MJ_SET_INFORMATION, 0, FileBellPreSetInfo, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION gFileBellRegistration = {
    sizeof(FLT_REGISTRATION),       /* Size */
    FLT_REGISTRATION_VERSION,       /* Version */
    0,                              /* Flags */
    gFileBellContexts,              /* ContextRegistration */
    gFileBellCallbacks,             /* OperationRegistration */
    FileBellUnload,                 /* FilterUnloadCallback */
    FileBellInstanceSetup,          /* InstanceSetupCallback */
    FileBellInstanceQueryTeardown,  /* InstanceQueryTeardownCallback */
    NULL,                           /* InstanceTeardownStartCallback */
    NULL,                           /* InstanceTeardownCompleteCallback */
    NULL,                           /* GenerateFileNameCallback */
    NULL,                           /* NormalizeNameComponentCallback */
    NULL,                           /* NormalizeContextCleanupCallback */
    NULL,                           /* TransactionNotificationCallback */
    NULL,                           /* NormalizeNameComponentExCallback */
    NULL                            /* SectionNotificationCallback */
};

static NTSTATUS FileBellInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                      _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                                      _In_ DEVICE_TYPE VolumeDeviceType,
                                      _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    PFILEBELL_INSTANCE_CONTEXT ctx = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);

    /* 跳过命名管道、邮槽、裸卷、光盘等非本地磁盘文件系统的挂载 */
    switch (VolumeFilesystemType) {
    case FLT_FSTYPE_NPFS:
    case FLT_FSTYPE_MSFS:
    case FLT_FSTYPE_RAW:
    case FLT_FSTYPE_FS_REC:
    case FLT_FSTYPE_CDFS:
    case FLT_FSTYPE_UDFS:
        return STATUS_FLT_DO_NOT_ATTACH;
    default:
        break;
    }

    status = FltAllocateContext(FltObjects->Filter,
                                FLT_INSTANCE_CONTEXT,
                                sizeof(FILEBELL_INSTANCE_CONTEXT),
                                NonPagedPoolNx,
                                &ctx);
    if (!NT_SUCCESS(status)) {
        /* 分配上下文失败时仍允许挂载，后续仅按非网络卷处理 */
        return STATUS_SUCCESS;
    }

    ctx->IsNetworkVolume =
        (VolumeFilesystemType == FLT_FSTYPE_LANMAN ||
         VolumeFilesystemType == FLT_FSTYPE_MUP ||
         VolumeFilesystemType == FLT_FSTYPE_NFS ||
         VolumeFilesystemType == FLT_FSTYPE_WEBDAV ||
         VolumeFilesystemType == FLT_FSTYPE_RDPDR)
            ? TRUE
            : FALSE;

    status = FltSetInstanceContext(FltObjects->Instance,
                                   FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                   ctx,
                                   NULL);
    FltReleaseContext(ctx);
    UNREFERENCED_PARAMETER(status);
    return STATUS_SUCCESS;
}

static NTSTATUS FileBellInstanceQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                              _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

static NTSTATUS FileBellUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    /* 1) 先关端口并等待所有在途请求释放；2) 卸载过滤，确保回调全部返回；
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
        FltUnregisterFilter(gFileBellFilterHandle);
        gFileBellFilterHandle = NULL;
        FileBellPortCleanup();
        FileBellPolicyUninitialize();
        return status;
    }

    DbgPrint("FileBell: filter started (v3, port=\\FileBellPort)\n");
    return STATUS_SUCCESS;
}

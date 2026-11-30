/*
 * Filter Manager 通信端口（\FileBellPort，v3）。
 *
 * 关键并发与内存安全保证：
 *   - 每次连接分配独立的 FILEBELL_CLIENT_CONNECTION（含独立 EX_RUNDOWN_REF）；
 *   - 断连或卸载时先从 gActiveConn 摘除并等待 ExWaitForRundownProtectionRelease 归零，
 *     确认所有在途 FltSendMessage 完全退出后，才调用 FltCloseClientPort 与释放对象，
 *     彻底根除端口 UAF 与重连复用竞态；
 *   - 使用 gDisconnectRundown 保护 Uninitialize 与并发 Disconnect 回调之间的时序。
 */

#include "FileBell.h"

typedef struct _FILEBELL_CLIENT_CONNECTION {
    PFLT_FILTER Filter;
    PFLT_PORT ClientPort;
    HANDLE ProcessId;
    EX_RUNDOWN_REF Rundown;
} FILEBELL_CLIENT_CONNECTION;

static PFLT_PORT gServerPort = NULL;
static FILEBELL_CLIENT_CONNECTION *gActiveConn = NULL;
static EX_PUSH_LOCK gPortLock;
static EX_RUNDOWN_REF gDisconnectRundown;
static BOOLEAN gPortStopping = FALSE;
static BOOLEAN gPortInitialized = FALSE;
static LONG64 gNextRequestId = 0;
static LONG64 gIpcRequests = 0;
static LONG64 gIpcTimeouts = 0;

static VOID DestroyConnection(_In_ FILEBELL_CLIENT_CONNECTION *Conn)
{
    if (Conn == NULL) {
        return;
    }
    ExWaitForRundownProtectionRelease(&Conn->Rundown);
    if (Conn->ClientPort != NULL && Conn->Filter != NULL) {
        FltCloseClientPort(Conn->Filter, &Conn->ClientPort);
    }
    ExFreePoolWithTag(Conn, FILEBELL_POOL_TAG);
}

static NTSTATUS FileBellPortConnect(_In_ PFLT_PORT ClientPort,
                                    _In_opt_ PVOID ServerPortCookie,
                                    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
                                    _In_ ULONG SizeOfContext,
                                    _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    FILEBELL_CLIENT_CONNECTION *conn;

    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);

    *ConnectionCookie = NULL;

    if (!gPortInitialized || gFileBellFilterHandle == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }

    conn = (FILEBELL_CLIENT_CONNECTION *)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(FILEBELL_CLIENT_CONNECTION),
        FILEBELL_POOL_TAG);
    if (conn == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(conn, sizeof(*conn));
    conn->Filter = gFileBellFilterHandle;
    conn->ClientPort = ClientPort;
    conn->ProcessId = PsGetCurrentProcessId();
    ExInitializeRundownProtection(&conn->Rundown);

    FltAcquirePushLockExclusive(&gPortLock);
    if (gPortStopping || gActiveConn != NULL) {
        FltReleasePushLock(&gPortLock);
        ExFreePoolWithTag(conn, FILEBELL_POOL_TAG);
        return STATUS_CONNECTION_REFUSED;
    }
    gActiveConn = conn;
    FltReleasePushLock(&gPortLock);

    *ConnectionCookie = conn;
    DbgPrint("FileBell: service connected (pid=%lu)\n",
             (ULONG)(ULONG_PTR)conn->ProcessId);
    return STATUS_SUCCESS;
}

static VOID FileBellPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    FILEBELL_CLIENT_CONNECTION *conn = NULL;

    if (!gPortInitialized || ConnectionCookie == NULL) {
        return;
    }
    if (!ExAcquireRundownProtection(&gDisconnectRundown)) {
        return;
    }

    FltAcquirePushLockExclusive(&gPortLock);
    if (gActiveConn == (FILEBELL_CLIENT_CONNECTION *)ConnectionCookie) {
        conn = gActiveConn;
        gActiveConn = NULL;
    }
    FltReleasePushLock(&gPortLock);

    if (conn != NULL) {
        DestroyConnection(conn);
        FileBellFastCacheFlush();
        DbgPrint("FileBell: service disconnected\n");
    }

    ExReleaseRundownProtection(&gDisconnectRundown);
}

static NTSTATUS FileBellPortMessage(_In_opt_ PVOID PortCookie,
                                    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
                                    _In_ ULONG InputBufferLength,
                                    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
                                    _In_ ULONG OutputBufferLength,
                                    _Out_ PULONG ReturnOutputBufferLength)
{
    const FILEBELL_MESSAGE_HEADER *header;

    UNREFERENCED_PARAMETER(PortCookie);

    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL || InputBufferLength < sizeof(FILEBELL_MESSAGE_HEADER)) {
        return STATUS_INVALID_PARAMETER;
    }

    header = (const FILEBELL_MESSAGE_HEADER *)InputBuffer;
    if (header->Version != FILEBELL_PROTOCOL_VERSION ||
        header->Size != InputBufferLength) {
        return STATUS_INVALID_PARAMETER;
    }

    switch (header->Type) {
    case FILEBELL_MSG_SYNC_CONFIG:
        return FileBellPolicyReplaceConfig((const UCHAR *)InputBuffer, InputBufferLength);

    case FILEBELL_MSG_FLUSH_CACHE:
        if (InputBufferLength != sizeof(FILEBELL_MESSAGE_HEADER)) {
            return STATUS_INVALID_PARAMETER;
        }
        FileBellFastCacheFlush();
        return STATUS_SUCCESS;

    case FILEBELL_MSG_QUERY_INFO:
        if (InputBufferLength != sizeof(FILEBELL_MESSAGE_HEADER)) {
            return STATUS_INVALID_PARAMETER;
        }
        if (OutputBuffer == NULL || OutputBufferLength < sizeof(FILEBELL_DRIVER_INFO_REPLY)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        {
            FILEBELL_DRIVER_INFO_REPLY *info = (FILEBELL_DRIVER_INFO_REPLY *)OutputBuffer;
            ULONG activeEntries = 0;
            ULONG64 cacheHits = 0;
            ULONG64 ipcReq = 0;
            ULONG64 ipcTo = 0;

            FileBellFastCacheGetStats(&activeEntries, &cacheHits);
            FileBellPortGetStats(&ipcReq, &ipcTo);

            RtlZeroMemory(info, sizeof(*info));
            info->Header.Size = sizeof(FILEBELL_DRIVER_INFO_REPLY);
            info->Header.Version = FILEBELL_PROTOCOL_VERSION;
            info->Header.Type = FILEBELL_MSG_QUERY_INFO;
            info->Capabilities =
                FILEBELL_CAP_VARLEN_RULES |
                FILEBELL_CAP_EXCLUDE_RULES |
                FILEBELL_CAP_FILE_PATTERNS |
                FILEBELL_CAP_FAST_CACHE |
                FILEBELL_CAP_TRUNCATE |
                FILEBELL_CAP_PROC_CREATETIME;
            info->ConfigFlags = FileBellPolicyGetFlags();
            info->RuleCount = FileBellPolicyGetRuleCount();
            info->CacheEntries = activeEntries;
            info->FastCacheHits = cacheHits;
            info->IpcRequests = ipcReq;
            info->IpcTimeouts = ipcTo;

            *ReturnOutputBufferLength = sizeof(FILEBELL_DRIVER_INFO_REPLY);
            return STATUS_SUCCESS;
        }

    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

NTSTATUS FileBellPortInitialize(_In_ PFLT_FILTER Filter)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;

    FltInitializePushLock(&gPortLock);
    ExInitializeRundownProtection(&gDisconnectRundown);
    gActiveConn = NULL;
    gServerPort = NULL;
    gPortStopping = FALSE;
    gPortInitialized = TRUE;
    InterlockedExchange64(&gIpcRequests, 0);
    InterlockedExchange64(&gIpcTimeouts, 0);

    /* FltBuildDefaultSecurityDescriptor 仅授予 SYSTEM 与 Administrators 访问权限 */
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltDeletePushLock(&gPortLock);
        gPortInitialized = FALSE;
        return status;
    }

    RtlInitUnicodeString(&portName, FILEBELL_PORT_NAME);
    InitializeObjectAttributes(&oa,
                               &portName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL,
                               sd);

    status = FltCreateCommunicationPort(Filter,
                                        &gServerPort,
                                        &oa,
                                        NULL,
                                        FileBellPortConnect,
                                        FileBellPortDisconnect,
                                        FileBellPortMessage,
                                        1);

    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        gServerPort = NULL;
        FltDeletePushLock(&gPortLock);
        gPortInitialized = FALSE;
        return status;
    }

    DbgPrint("FileBell: communication port \\FileBellPort ready (v3)\n");
    return STATUS_SUCCESS;
}

VOID FileBellPortUninitialize(VOID)
{
    FILEBELL_CLIENT_CONNECTION *conn = NULL;

    if (!gPortInitialized) {
        return;
    }

    FltAcquirePushLockExclusive(&gPortLock);
    gPortStopping = TRUE;
    conn = gActiveConn;
    gActiveConn = NULL;
    FltReleasePushLock(&gPortLock);

    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }

    if (conn != NULL) {
        DestroyConnection(conn);
    }

    /* 等待所有并发中的 Disconnect 回调退出 */
    ExWaitForRundownProtectionRelease(&gDisconnectRundown);
}

VOID FileBellPortCleanup(VOID)
{
    if (!gPortInitialized) {
        return;
    }

    FltDeletePushLock(&gPortLock);
    gPortInitialized = FALSE;
}

BOOLEAN FileBellPortIsClientProcess(_In_ HANDLE ProcessId)
{
    BOOLEAN isClient = FALSE;

    if (!gPortInitialized || ProcessId == NULL) {
        return FALSE;
    }

    FltAcquirePushLockShared(&gPortLock);
    if (gActiveConn != NULL && gActiveConn->ProcessId == ProcessId) {
        isClient = TRUE;
    }
    FltReleasePushLock(&gPortLock);
    return isClient;
}

VOID FileBellPortGetStats(_Out_ ULONG64 *OutIpcRequests,
                          _Out_ ULONG64 *OutIpcTimeouts)
{
    *OutIpcRequests = (ULONG64)InterlockedCompareExchange64(&gIpcRequests, 0, 0);
    *OutIpcTimeouts = (ULONG64)InterlockedCompareExchange64(&gIpcTimeouts, 0, 0);
}

static VOID CopyUnicodeToFixedBuffer(_Out_writes_(DestChars) WCHAR *Dest,
                                     _In_ ULONG DestChars,
                                     _In_opt_ PCUNICODE_STRING Src)
{
    ULONG copyChars;

    if (DestChars == 0) {
        return;
    }
    Dest[0] = L'\0';
    if (Src == NULL || Src->Buffer == NULL || Src->Length == 0) {
        return;
    }

    copyChars = Src->Length / sizeof(WCHAR);
    if (copyChars >= DestChars) {
        copyChars = DestChars - 1;
    }
    RtlCopyMemory(Dest, Src->Buffer, copyChars * sizeof(WCHAR));
    Dest[copyChars] = L'\0';
}

static ULONG AccessKindToOpMask(_In_ FILEBELL_ACCESS_KIND Kind)
{
    switch (Kind) {
    case FILEBELL_ACCESS_READ:
        return FILEBELL_OPMASK_READ;
    case FILEBELL_ACCESS_WRITE:
        return FILEBELL_OPMASK_WRITE;
    case FILEBELL_ACCESS_DELETE:
        return FILEBELL_OPMASK_DELETE;
    case FILEBELL_ACCESS_RENAME:
        return FILEBELL_OPMASK_RENAME;
    case FILEBELL_ACCESS_TRUNCATE:
        return FILEBELL_OPMASK_TRUNCATE;
    default:
        return FILEBELL_OPMASK_READ;
    }
}

FILEBELL_DECISION FileBellPortAskUserMode(_In_ PFLT_CALLBACK_DATA Data,
                                          _In_ HANDLE ProcessId,
                                          _In_ ULONG64 ProcessCreateTime,
                                          _In_ ULONG DirId,
                                          _In_ FILEBELL_OP_TYPE OpType,
                                          _In_ FILEBELL_ACCESS_KIND AccessKind,
                                          _In_ ULONG DesiredAccess,
                                          _In_ ULONG CreateDisposition,
                                          _In_ ULONG CreateOptions,
                                          _In_ ULONG SetInfoClass,
                                          _In_ PCUNICODE_STRING FilePath,
                                          _In_opt_ PCUNICODE_STRING DestPath)
{
    FILEBELL_CLIENT_CONNECTION *conn = NULL;
    PFLT_PORT clientPort = NULL;
    BOOLEAN acquired = FALSE;
    FILEBELL_ACCESS_REQUEST *req = NULL;
    FILEBELL_ACCESS_REPLY reply;
    ULONG replyLen = sizeof(reply);
    ULONG sessionId = 0;
    ULONG timeoutMs;
    LARGE_INTEGER timeout;
    NTSTATUS status;
    FILEBELL_DECISION decision = FILEBELL_DECISION_DENY;

    if (!gPortInitialized || gFileBellFilterHandle == NULL) {
        return (FileBellPolicyGetFlags() & FILEBELL_CFG_FAIL_OPEN_NO_SERVICE)
                   ? FILEBELL_DECISION_ALLOW_ONCE
                   : FILEBELL_DECISION_DENY;
    }

    if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
        return FILEBELL_DECISION_DENY;
    }

    FltAcquirePushLockShared(&gPortLock);
    if (!gPortStopping && gActiveConn != NULL) {
        if (ExAcquireRundownProtection(&gActiveConn->Rundown)) {
            conn = gActiveConn;
            clientPort = conn->ClientPort;
            acquired = TRUE;
        }
    }
    FltReleasePushLock(&gPortLock);

    if (!acquired || conn == NULL || clientPort == NULL) {
        if (acquired && conn != NULL) {
            ExReleaseRundownProtection(&conn->Rundown);
        }
        return (FileBellPolicyGetFlags() & FILEBELL_CFG_FAIL_OPEN_NO_SERVICE)
                   ? FILEBELL_DECISION_ALLOW_ONCE
                   : FILEBELL_DECISION_DENY;
    }

    req = (FILEBELL_ACCESS_REQUEST *)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(FILEBELL_ACCESS_REQUEST),
        FILEBELL_POOL_TAG);
    if (req == NULL) {
        ExReleaseRundownProtection(&conn->Rundown);
        return FILEBELL_DECISION_DENY;
    }

    if (Data != NULL) {
        ULONG sid = 0;
        if (NT_SUCCESS(FltGetRequestorSessionId(Data, &sid))) {
            sessionId = sid;
        }
    }

    RtlZeroMemory(req, sizeof(*req));
    req->Header.Size = sizeof(FILEBELL_ACCESS_REQUEST);
    req->Header.Version = FILEBELL_PROTOCOL_VERSION;
    req->Header.Type = FILEBELL_MSG_ACCESS_REQUEST;
    req->RequestId = (FILEBELL_U64)InterlockedIncrement64(&gNextRequestId);
    req->ProcessId = (FILEBELL_U64)(ULONG_PTR)ProcessId;
    req->ProcessCreateTime = ProcessCreateTime;
    req->ParentProcessId = 0;
    req->SessionId = sessionId;
    req->RuleDirId = DirId;
    req->OpType = (FILEBELL_U32)OpType;
    req->AccessKind = (FILEBELL_U32)AccessKind;
    req->DesiredAccess = DesiredAccess;
    req->CreateDisposition = CreateDisposition;
    req->CreateOptions = CreateOptions;
    req->SetInfoClass = SetInfoClass;
    CopyUnicodeToFixedBuffer(req->FilePath, FILEBELL_MAX_FILE_PATH_CHARS, FilePath);
    CopyUnicodeToFixedBuffer(req->DestPath, FILEBELL_MAX_DEST_PATH_CHARS, DestPath);

    timeoutMs = FileBellPolicyGetTimeoutMs();
    timeout.QuadPart = -((LONGLONG)timeoutMs) * 10000LL;

    RtlZeroMemory(&reply, sizeof(reply));
    InterlockedIncrement64(&gIpcRequests);

    status = FltSendMessage(conn->Filter,
                            &clientPort,
                            req,
                            sizeof(*req),
                            &reply,
                            &replyLen,
                            &timeout);

    ExReleaseRundownProtection(&conn->Rundown);

    if (status == STATUS_TIMEOUT) {
        InterlockedIncrement64(&gIpcTimeouts);
    }

    if (NT_SUCCESS(status) &&
        status != STATUS_TIMEOUT &&
        replyLen == sizeof(FILEBELL_ACCESS_REPLY) &&
        reply.Header.Version == FILEBELL_PROTOCOL_VERSION &&
        reply.Header.Type == FILEBELL_MSG_ACCESS_REPLY &&
        reply.Header.Size == sizeof(FILEBELL_ACCESS_REPLY) &&
        reply.RequestId == req->RequestId) {
        if (reply.Decision == FILEBELL_DECISION_ALLOW_ONCE ||
            reply.Decision == FILEBELL_DECISION_ALLOW_ALWAYS) {
            decision = (FILEBELL_DECISION)reply.Decision;
        } else {
            decision = FILEBELL_DECISION_DENY;
        }

        if (reply.CacheTtlMs > 0 && reply.CacheOpMask != 0) {
            ULONG safeMask = reply.CacheOpMask & AccessKindToOpMask(AccessKind);
            if (reply.CacheOpMask != 0 && safeMask == 0) {
                safeMask = reply.CacheOpMask;
            }
            FileBellFastCacheInsert(
                ProcessId,
                ProcessCreateTime,
                DirId,
                decision,
                reply.CacheOpMask,
                reply.CacheTtlMs);
        }
    }

    ExFreePoolWithTag(req, FILEBELL_POOL_TAG);
    return decision;
}

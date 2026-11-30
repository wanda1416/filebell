/*
 * Filebell 内核 <-> 用户态协议（v3）
 *
 * 该文件被驱动（内核 C）引用；Rust 服务端（driver_client.rs）按完全一致的布局实现结构体。
 * 任何字段变更都必须同步两侧，并递增 FILEBELL_PROTOCOL_VERSION。
 *
 * 设计原则（v3 语义层封板）：
 *   - 内核只上报不可变的 OS 原语（CREATE / RENAME / SET_DELETE / SET_TRUNCATE）与原始标志，
 *     不耦合用户态脚本/签名/业务规则；
 *   - 携带 (ProcessId, ProcessCreateTime) 作为不可复用的进程唯一键；
 *   - 配置下发采用 8 字节对齐的变长规则表，支持 PROTECT / OBSERVE / EXCLUDE 与文件通配符；
 *   - 审批回复可携带 CacheTtlMs + CacheOpMask，由内核做短期无业务耦合的 Fast-Path 缓存。
 */

#pragma once

#if defined(_KERNEL_MODE)
typedef UINT16 FILEBELL_U16;
typedef UINT32 FILEBELL_U32;
typedef UINT64 FILEBELL_U64;
typedef WCHAR FILEBELL_WCHAR;
#else
#include <stddef.h>
#include <stdint.h>
typedef uint16_t FILEBELL_U16;
typedef uint32_t FILEBELL_U32;
typedef uint64_t FILEBELL_U64;
typedef wchar_t FILEBELL_WCHAR;
#endif

#define FILEBELL_PROTOCOL_VERSION 3

/* Filter Manager 通信端口名称 */
#define FILEBELL_PORT_NAME L"\\FileBellPort"

/* 单条消息上限（64KB，容纳变长 SYNC_CONFIG 规则表） */
#define FILEBELL_MAX_MESSAGE_SIZE 65536

/* 路径与规则缓冲上限 */
#define FILEBELL_MAX_FILE_PATH_CHARS 1040
#define FILEBELL_MAX_DEST_PATH_CHARS 520
#define FILEBELL_MAX_SYNC_RULES 256
#define FILEBELL_MAX_RULE_PATH_CHARS 1024
#define FILEBELL_MAX_RULE_PATTERN_CHARS 512

typedef enum _FILEBELL_MESSAGE_TYPE {
    FILEBELL_MSG_ACCESS_REQUEST = 1,
    FILEBELL_MSG_ACCESS_REPLY = 2,
    FILEBELL_MSG_SYNC_CONFIG = 3,
    FILEBELL_MSG_FLUSH_CACHE = 4,
    FILEBELL_MSG_QUERY_INFO = 5,
} FILEBELL_MESSAGE_TYPE;

/* 操作系统原语类型 */
typedef enum _FILEBELL_OP_TYPE {
    FILEBELL_OP_CREATE = 1,
    FILEBELL_OP_RENAME = 2,
    FILEBELL_OP_SET_DELETE = 3,
    FILEBELL_OP_SET_TRUNCATE = 4,
} FILEBELL_OP_TYPE;

typedef enum _FILEBELL_ACCESS_KIND {
    FILEBELL_ACCESS_READ = 1,
    FILEBELL_ACCESS_WRITE = 2,
    FILEBELL_ACCESS_DELETE = 3,
    FILEBELL_ACCESS_RENAME = 4,
    FILEBELL_ACCESS_TRUNCATE = 5,
} FILEBELL_ACCESS_KIND;

typedef enum _FILEBELL_RULE_KIND {
    FILEBELL_RULE_OBSERVE = 1,
    FILEBELL_RULE_PROTECT = 2,
    FILEBELL_RULE_EXCLUDE = 3,
} FILEBELL_RULE_KIND;

typedef enum _FILEBELL_DECISION {
    FILEBELL_DECISION_ALLOW_ONCE = 1,
    FILEBELL_DECISION_ALLOW_ALWAYS = 2,
    FILEBELL_DECISION_DENY = 3,
    FILEBELL_DECISION_DENY_ALWAYS = 4,
} FILEBELL_DECISION;

/* 决定来源，用于日志与排查，不参与授权判断 */
typedef enum _FILEBELL_DECISION_SOURCE {
    FILEBELL_SOURCE_USER = 1,
    FILEBELL_SOURCE_RULE_ALLOW = 2,
    FILEBELL_SOURCE_RULE_DENY = 3,
    FILEBELL_SOURCE_IGNORE = 4,
    FILEBELL_SOURCE_TIMEOUT = 5,
    FILEBELL_SOURCE_ERROR = 6,
} FILEBELL_DECISION_SOURCE;

/* 操作掩码（用于规则过滤与 Fast-Path 缓存位图） */
#define FILEBELL_OPMASK_READ     0x00000001U
#define FILEBELL_OPMASK_WRITE    0x00000002U
#define FILEBELL_OPMASK_DELETE   0x00000004U
#define FILEBELL_OPMASK_RENAME   0x00000008U
#define FILEBELL_OPMASK_TRUNCATE 0x00000010U
#define FILEBELL_OPMASK_ALL      0x0000001FU

/* 全局内核配置开关 */
#define FILEBELL_CFG_FAIL_OPEN_NO_SERVICE  0x00000001U
#define FILEBELL_CFG_INTERCEPT_TRUNCATE    0x00000002U
#define FILEBELL_CFG_SKIP_NETWORK_VOLUMES  0x00000004U
#define FILEBELL_CFG_ENABLE_FAST_CACHE     0x00000008U
#define FILEBELL_CFG_DEFAULT_FLAGS \
    (FILEBELL_CFG_INTERCEPT_TRUNCATE | FILEBELL_CFG_SKIP_NETWORK_VOLUMES | FILEBELL_CFG_ENABLE_FAST_CACHE)

/* 驱动能力位 */
#define FILEBELL_CAP_VARLEN_RULES    0x00000001U
#define FILEBELL_CAP_EXCLUDE_RULES   0x00000002U
#define FILEBELL_CAP_FILE_PATTERNS   0x00000004U
#define FILEBELL_CAP_FAST_CACHE      0x00000008U
#define FILEBELL_CAP_TRUNCATE        0x00000010U
#define FILEBELL_CAP_PROC_CREATETIME 0x00000020U

#pragma pack(push, 8)

typedef struct _FILEBELL_MESSAGE_HEADER {
    FILEBELL_U32 Size;      /* 整条消息字节数，含 Header */
    FILEBELL_U16 Version;   /* FILEBELL_PROTOCOL_VERSION */
    FILEBELL_U16 Type;      /* FILEBELL_MESSAGE_TYPE */
} FILEBELL_MESSAGE_HEADER;

/* 驱动 -> 服务：访问审批请求 */
typedef struct _FILEBELL_ACCESS_REQUEST {
    FILEBELL_MESSAGE_HEADER Header;

    FILEBELL_U64 RequestId;         /* 驱动分配，回复必须原样带回 */
    FILEBELL_U64 ProcessId;
    FILEBELL_U64 ProcessCreateTime; /* 进程创建时间，消除 PID 复用歧义 */
    FILEBELL_U64 ParentProcessId;   /* 0 表示未知 */
    FILEBELL_U32 SessionId;
    FILEBELL_U32 RuleDirId;         /* 命中的受保护目录 ID */
    FILEBELL_U32 OpType;            /* FILEBELL_OP_TYPE */
    FILEBELL_U32 AccessKind;        /* FILEBELL_ACCESS_KIND */
    FILEBELL_U32 DesiredAccess;     /* Create 的 DesiredAccess */
    FILEBELL_U32 CreateDisposition; /* Create 的 Disposition */
    FILEBELL_U32 CreateOptions;     /* Create 的 CreateOptions */
    FILEBELL_U32 SetInfoClass;      /* SetInformation 的 FileInformationClass */

    /* 以 NUL 结尾；截断时保证仍有终止符 */
    FILEBELL_WCHAR FilePath[FILEBELL_MAX_FILE_PATH_CHARS];
    FILEBELL_WCHAR DestPath[FILEBELL_MAX_DEST_PATH_CHARS];
} FILEBELL_ACCESS_REQUEST;

/* 服务 -> 驱动：访问审批回复 */
typedef struct _FILEBELL_ACCESS_REPLY {
    FILEBELL_MESSAGE_HEADER Header;

    FILEBELL_U64 RequestId;
    FILEBELL_U32 Decision;    /* FILEBELL_DECISION */
    FILEBELL_U32 Source;      /* FILEBELL_DECISION_SOURCE */
    FILEBELL_U32 CacheTtlMs;  /* 0 表示不写入内核 Fast-Path 缓存 */
    FILEBELL_U32 CacheOpMask; /* 允许缓存的操作掩码（FILEBELL_OPMASK_*） */
} FILEBELL_ACCESS_REPLY;

/* 服务 -> 驱动：变长配置下发消息头，紧随 RuleCount 条 FILEBELL_SYNC_RULE_RECORD */
typedef struct _FILEBELL_SYNC_CONFIG_HEADER {
    FILEBELL_MESSAGE_HEADER Header;
    FILEBELL_U32 ConfigFlags;       /* FILEBELL_CFG_* */
    FILEBELL_U32 RequestTimeoutMs;  /* 用户态审批等待超时（毫秒） */
    FILEBELL_U32 RuleCount;
    FILEBELL_U32 Reserved;
} FILEBELL_SYNC_CONFIG_HEADER;

/* 紧随其后：WCHAR Path[PathChars + 1]，WCHAR Patterns[PatternChars + 1]，末尾零填充至 8 字节对齐 */
typedef struct _FILEBELL_SYNC_RULE_RECORD {
    FILEBELL_U32 RecordSize;    /* 本条记录总字节数（含尾部对齐填充，必须为 8 的倍数） */
    FILEBELL_U32 DirId;
    FILEBELL_U32 Kind;          /* FILEBELL_RULE_KIND */
    FILEBELL_U32 OpMask;        /* FILEBELL_OPMASK_* */
    FILEBELL_U32 PathChars;     /* 不含结尾 NUL */
    FILEBELL_U32 PatternChars;  /* 不含结尾 NUL，0 表示匹配全部文件 */
    FILEBELL_U32 Reserved1;
    FILEBELL_U32 Reserved2;
} FILEBELL_SYNC_RULE_RECORD;

/* 服务 <-> 驱动：驱动状态与能力查询回复 */
typedef struct _FILEBELL_DRIVER_INFO_REPLY {
    FILEBELL_MESSAGE_HEADER Header;
    FILEBELL_U32 Capabilities;
    FILEBELL_U32 ConfigFlags;
    FILEBELL_U32 RuleCount;
    FILEBELL_U32 CacheEntries;
    FILEBELL_U64 FastCacheHits;
    FILEBELL_U64 IpcRequests;
    FILEBELL_U64 IpcTimeouts;
} FILEBELL_DRIVER_INFO_REPLY;

#pragma pack(pop)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(FILEBELL_MESSAGE_HEADER) == 8, "Header size mismatch");
_Static_assert(sizeof(FILEBELL_ACCESS_REPLY) == 32, "Reply size mismatch");
_Static_assert(sizeof(FILEBELL_ACCESS_REQUEST) == 3192, "Request size mismatch");
_Static_assert(sizeof(FILEBELL_SYNC_CONFIG_HEADER) == 24, "SyncConfigHeader size mismatch");
_Static_assert(sizeof(FILEBELL_SYNC_RULE_RECORD) == 32, "SyncRuleRecord size mismatch");
_Static_assert(sizeof(FILEBELL_DRIVER_INFO_REPLY) == 48, "DriverInfoReply size mismatch");
#endif

/*
 * Filebell 内核 <-> 用户态协议（v2）
 *
 * 该文件被驱动（内核 C）引用；Rust 服务端（driver_client.rs）按完全一致的布局实现结构体。
 * 任何字段变更都必须同步两侧，并递增 FILEBELL_PROTOCOL_VERSION。
 *
 * 约定：
 *   - 所有整数使用固定宽度类型；
 *   - 字符串统一为 UTF-16（内核 WCHAR / 用户态 u16 在 Windows 下均为 2 字节）；
 *   - 结构体按 8 字节对齐；
 *   - 未知版本、未知消息类型、长度不符一律丢弃，不得猜测。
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

#define FILEBELL_PROTOCOL_VERSION 2

/* Filter Manager 通信端口名称 */
#define FILEBELL_PORT_NAME L"\\FileBellPort"

/* 单条消息上限：需容纳 SYNC_DIRS（64 条目录 * 528B + 头），取 64KB */
#define FILEBELL_MAX_MESSAGE_SIZE 65536

/* 路径缓冲长度 */
#define FILEBELL_MAX_PROCESS_PATH_CHARS 520
#define FILEBELL_MAX_FILE_PATH_CHARS 1040

/* 动态受保护目录上限（服务通过 SYNC_DIRS 下发到内核） */
#define FILEBELL_MAX_SYNC_DIRS 64
#define FILEBELL_MAX_DIR_PREFIX_CHARS 260

typedef enum _FILEBELL_MESSAGE_TYPE {
    FILEBELL_MSG_ACCESS_REQUEST = 1,
    FILEBELL_MSG_ACCESS_REPLY = 2,
    FILEBELL_MSG_SYNC_DIRS = 3,
} FILEBELL_MESSAGE_TYPE;

typedef enum _FILEBELL_ACCESS_KIND {
    FILEBELL_ACCESS_READ = 1,
    FILEBELL_ACCESS_WRITE = 2,
    FILEBELL_ACCESS_DELETE = 3,
} FILEBELL_ACCESS_KIND;

typedef enum _FILEBELL_DIR_MODE {
    FILEBELL_DIR_MODE_OBSERVE = 1,
    FILEBELL_DIR_MODE_PROTECT = 2,
} FILEBELL_DIR_MODE;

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
    FILEBELL_U64 ParentProcessId;   /* 0 表示未知 */
    FILEBELL_U32 SessionId;
    FILEBELL_U32 DesiredAccess;     /* Create 的 DesiredAccess */
    FILEBELL_U32 CreateDisposition; /* Create 的 Disposition */
    FILEBELL_U32 AccessKind;        /* FILEBELL_ACCESS_KIND: Read / Write / Delete */

    /* 以 NUL 结尾；截断时保证仍有终止符 */
    FILEBELL_WCHAR ProcessPath[FILEBELL_MAX_PROCESS_PATH_CHARS];
    FILEBELL_WCHAR FilePath[FILEBELL_MAX_FILE_PATH_CHARS];
} FILEBELL_ACCESS_REQUEST;

/* 服务 -> 驱动：访问审批回复 */
typedef struct _FILEBELL_ACCESS_REPLY {
    FILEBELL_MESSAGE_HEADER Header;

    FILEBELL_U64 RequestId;
    FILEBELL_U32 Decision;  /* FILEBELL_DECISION */
    FILEBELL_U32 Source;    /* FILEBELL_DECISION_SOURCE */
} FILEBELL_ACCESS_REPLY;

/* 服务 -> 驱动：单条受保护目录项（NT 设备路径前缀，如 \Device\HarddiskVolume3\FileBellTest） */
typedef struct _FILEBELL_SYNC_DIR_ENTRY {
    FILEBELL_U32 Mode;      /* FILEBELL_DIR_MODE */
    FILEBELL_U32 Reserved;
    FILEBELL_WCHAR Prefix[FILEBELL_MAX_DIR_PREFIX_CHARS];
} FILEBELL_SYNC_DIR_ENTRY;

/* 服务 -> 驱动：全量替换受保护目录表 */
typedef struct _FILEBELL_SYNC_DIRS_MSG {
    FILEBELL_MESSAGE_HEADER Header;
    FILEBELL_U32 Count;
    FILEBELL_U32 Reserved;
    FILEBELL_SYNC_DIR_ENTRY Entries[FILEBELL_MAX_SYNC_DIRS];
} FILEBELL_SYNC_DIRS_MSG;

#pragma pack(pop)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(FILEBELL_MESSAGE_HEADER) == 8, "Header size mismatch");
_Static_assert(sizeof(FILEBELL_ACCESS_REPLY) == 24, "Reply size mismatch");
_Static_assert(sizeof(FILEBELL_ACCESS_REQUEST) == 3168, "Request size mismatch");
_Static_assert(sizeof(FILEBELL_SYNC_DIR_ENTRY) == 528, "SyncDirEntry size mismatch");
#endif

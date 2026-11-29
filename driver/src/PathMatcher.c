/*
 * 路径匹配。
 *
 * 只做目录边界匹配，不做子串匹配：
 *   \FileBellTest           保护
 *   \FileBellTest\a.txt     保护
 *   \FileBellTest2\a.txt    不保护
 *
 * 输入是 FltParseFileNameInformation 之后的卷内相对路径，大小写不敏感。
 */

#include "FileBell.h"

BOOLEAN FileBellPathIsUnderPrefix(_In_ PCUNICODE_STRING Path,
                                  _In_ PCUNICODE_STRING Prefix)
{
    if (Path == NULL || Prefix == NULL ||
        Path->Buffer == NULL || Prefix->Buffer == NULL) {
        return FALSE;
    }

    if (Path->Length <= Prefix->Length) {
        return FALSE;
    }

    if (!RtlPrefixUnicodeString(Prefix, Path, TRUE)) {
        return FALSE;
    }

    /* 前缀后必须紧跟路径分隔符，避免 \FileBellTest 命中 \FileBellTest2 */
    return Path->Buffer[Prefix->Length / sizeof(WCHAR)] == L'\\';
}

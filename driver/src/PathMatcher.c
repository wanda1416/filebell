/*
 * 路径与文件通配符匹配（v3）。
 *
 * 1. 目录边界匹配（忽略目录本身，不做子串匹配）：
 *      \Device\HarddiskVolume3\FileBellTest           不保护（目录本身）
 *      \Device\HarddiskVolume3\FileBellTest\          不保护（目录本身）
 *      \Device\HarddiskVolume3\FileBellTest\a.txt     保护
 *      \Device\HarddiskVolume3\FileBellTest2\a.txt    不保护
 * 2. 文件通配符匹配（零分配、非递归双指针，支持 * 与 ?，忽略大小写）。
 */

#include "FileBell.h"

static UNICODE_STRING TrimTrailingSlashes(_In_ PCUNICODE_STRING Str)
{
    UNICODE_STRING trimmed = *Str;
    while (trimmed.Length > sizeof(WCHAR) &&
           trimmed.Buffer[(trimmed.Length / sizeof(WCHAR)) - 1] == L'\\') {
        trimmed.Length -= sizeof(WCHAR);
    }
    return trimmed;
}

BOOLEAN FileBellPathIsUnderPrefix(_In_ PCUNICODE_STRING Path,
                                  _In_ PCUNICODE_STRING Prefix)
{
    UNICODE_STRING trimmedPath;
    UNICODE_STRING trimmedPrefix;

    if (Path == NULL || Prefix == NULL ||
        Path->Buffer == NULL || Prefix->Buffer == NULL ||
        Prefix->Length == 0) {
        return FALSE;
    }

    trimmedPath = TrimTrailingSlashes(Path);
    trimmedPrefix = TrimTrailingSlashes(Prefix);

    if (trimmedPath.Length <= trimmedPrefix.Length) {
        return FALSE;
    }

    if (!RtlPrefixUnicodeString(&trimmedPrefix, &trimmedPath, TRUE)) {
        return FALSE;
    }

    /* 前缀后必须紧跟路径分隔符，避免 \FileBellTest 命中 \FileBellTest2 */
    if (trimmedPath.Buffer[trimmedPrefix.Length / sizeof(WCHAR)] != L'\\') {
        return FALSE;
    }

    /* 分隔符之后必须还有文件名字符 */
    return trimmedPath.Length > trimmedPrefix.Length + sizeof(WCHAR);
}

BOOLEAN FileBellPathEqualTrimmed(_In_ PCUNICODE_STRING A,
                                 _In_ PCUNICODE_STRING B)
{
    UNICODE_STRING ta;
    UNICODE_STRING tb;

    if (A == NULL || B == NULL || A->Buffer == NULL || B->Buffer == NULL) {
        return FALSE;
    }

    ta = TrimTrailingSlashes(A);
    tb = TrimTrailingSlashes(B);
    return RtlEqualUnicodeString(&ta, &tb, TRUE);
}

static BOOLEAN FileBellWildcardMatch(_In_reads_(NameChars) const WCHAR *Name,
                                     _In_ SIZE_T NameChars,
                                     _In_reads_(PatChars) const WCHAR *Pat,
                                     _In_ SIZE_T PatChars)
{
    SIZE_T ni = 0;
    SIZE_T pi = 0;
    SIZE_T starIdx = (SIZE_T)-1;
    SIZE_T matchIdx = 0;

    while (ni < NameChars) {
        if (pi < PatChars && Pat[pi] == L'*') {
            starIdx = pi++;
            matchIdx = ni;
        } else if (pi < PatChars &&
                   (Pat[pi] == L'?' ||
                    RtlUpcaseUnicodeChar(Pat[pi]) == RtlUpcaseUnicodeChar(Name[ni]))) {
            pi++;
            ni++;
        } else if (starIdx != (SIZE_T)-1) {
            pi = starIdx + 1;
            ni = ++matchIdx;
        } else {
            return FALSE;
        }
    }

    while (pi < PatChars && Pat[pi] == L'*') {
        pi++;
    }

    return pi == PatChars;
}

BOOLEAN FileBellMatchPatternList(_In_ PCUNICODE_STRING FileName,
                                 _In_ PCUNICODE_STRING PatternList)
{
    const WCHAR *patBuf;
    SIZE_T patTotal;
    SIZE_T nameChars;
    SIZE_T i = 0;

    if (PatternList == NULL || PatternList->Buffer == NULL || PatternList->Length == 0) {
        /* 未配置过滤规则时默认匹配目录下全部文件 */
        return TRUE;
    }
    if (FileName == NULL || FileName->Buffer == NULL || FileName->Length == 0) {
        return FALSE;
    }

    patBuf = PatternList->Buffer;
    patTotal = PatternList->Length / sizeof(WCHAR);
    nameChars = FileName->Length / sizeof(WCHAR);

    while (i < patTotal) {
        SIZE_T start;
        SIZE_T end;

        while (i < patTotal && (patBuf[i] == L';' || patBuf[i] == L',' || patBuf[i] == L' ')) {
            i++;
        }
        if (i >= patTotal) {
            break;
        }

        start = i;
        while (i < patTotal && patBuf[i] != L';' && patBuf[i] != L',') {
            i++;
        }
        end = i;
        while (end > start && patBuf[end - 1] == L' ') {
            end--;
        }

        if (end > start &&
            FileBellWildcardMatch(FileName->Buffer, nameChars, patBuf + start, end - start)) {
            return TRUE;
        }
    }

    return FALSE;
}

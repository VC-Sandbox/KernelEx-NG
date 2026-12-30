/* Shared between KEXSCHAN.DLL (schannel/kexschan.c) and kexnt's SSPI router (sspi_ext.c). */
#ifndef KEXSCHAN_H
#define KEXSCHAN_H
/* FreeContextBuffer: buffers handed out by KEXSCHAN or by kexnt's SSPI router carry this tag 8 bytes in front
 * (LocalAlloc block: DWORD tag, DWORD size, data), so they can be told from Windows 98 SECUR32's own buffers. */
#define KS_BUF_MAGIC 0x4253584Bu    /* 'KXSB' */
/* dwUpper of every credential/context handle KEXSCHAN makes */
#define KS_HANDLE_TAG_VALUE 0x4C53584Bu
#define S_UNKNOWN_CREDENTIALS_ ((LONG)0x8009030DL)
/* KexSchanVerifyResult(PCtxtHandle, DWORD *) bits */
#define KEXSCHAN_CERT_UNKNOWN_CA 0x01
#define KEXSCHAN_CERT_DATE       0x02
#define KEXSCHAN_CERT_NAME       0x04
#define KEXSCHAN_CERT_USAGE      0x08
#define KEXSCHAN_CERT_REVOKED    0x10
#define KEXSCHAN_CERT_OTHER      0x20
#endif

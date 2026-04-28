#ifndef SHIELDAV_H
#define SHIELDAV_H

#include <fltKernel.h>

#define SHIELDAV_PORT_NAME L"\\ShieldAVPort"
#define SHIELDAV_POOL_TAG 'vAdh'

typedef enum _SHIELDAV_MESSAGE_TYPE {
    MessageScanRequest = 1,
    MessageProcessCreate,
    MessageRegistryAccess
} SHIELDAV_MESSAGE_TYPE;

typedef enum _SHIELDAV_ACTION {
    ActionAllow = 0,
    ActionBlock,
    ActionQuarantine
} SHIELDAV_ACTION;

typedef struct _SHIELDAV_MESSAGE {
    SHIELDAV_MESSAGE_TYPE Type;
    HANDLE ProcessId;
    WCHAR FilePath[260];
    WCHAR ProcessName[64];
} SHIELDAV_MESSAGE, *PSHIELDAV_MESSAGE;

typedef struct _SHIELDAV_RESPONSE {
    SHIELDAV_ACTION Action;
    NTSTATUS Status;
} SHIELDAV_RESPONSE, *PSHIELDAV_RESPONSE;

extern PFLT_FILTER gFilterHandle;
extern PFLT_PORT gServerPort;
extern PFLT_PORT gClientPort;

extern CONST FLT_OPERATION_REGISTRATION ShieldAVOperations[];

FLT_PREOP_CALLBACK_STATUS
ShieldAVPreCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
ShieldAVPreWrite(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
ShieldAVPreSetInformation(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext
);

NTSTATUS
ShieldAVConnect(
    PFLT_PORT ClientPort,
    PVOID ServerPortCookie,
    PVOID ConnectionContext,
    ULONG SizeOfContext,
    PVOID *ConnectionPortCookie
);

VOID
ShieldAVDisconnect(
    PVOID ConnectionCookie
);

NTSTATUS
ShieldAVMessage(
    PVOID ConnectionCookie,
    PVOID InputBuffer,
    ULONG InputBufferSize,
    PVOID OutputBuffer,
    ULONG OutputBufferSize,
    PULONG ReturnOutputBufferLength
);

BOOLEAN
IsHoneyTokenFile(
    PUNICODE_STRING FileName
);

BOOLEAN
IsProtectedPath(
    PUNICODE_STRING FileName
);

#endif

#include <fltKernel.h>
#include <ntstrsafe.h>
#include "ShieldAV.h"

PFLT_FILTER gFilterHandle = NULL;
PFLT_PORT gServerPort = NULL;
PFLT_PORT gClientPort = NULL;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD ShieldAVUnload;

NTSTATUS
DriverEntry(
    PDRIVER_OBJECT DriverObject,
    PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;
    UNICODE_STRING portName;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    FLT_REGISTRATION filterRegistration;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&filterRegistration, sizeof(FLT_REGISTRATION));
    filterRegistration.Size = sizeof(FLT_REGISTRATION);
    filterRegistration.Version = FLT_REGISTRATION_VERSION;
    filterRegistration.ContextRegistration = NULL;
    filterRegistration.OperationRegistration = ShieldAVOperations;
    filterRegistration.FilterUnloadCallback = ShieldAVUnload;

    status = FltRegisterFilter(
        DriverObject,
        &filterRegistration,
        &gFilterHandle
    );

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilterHandle);
        return status;
    }

    RtlInitUnicodeString(&portName, SHIELDAV_PORT_NAME);
    InitializeObjectAttributes(
        &oa,
        &portName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        sd
    );

    status = FltCreateCommunicationPort(
        gFilterHandle,
        &gServerPort,
        &oa,
        NULL,
        ShieldAVConnect,
        ShieldAVDisconnect,
        ShieldAVMessage,
        1
    );

    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilterHandle);
        return status;
    }

    status = FltStartFiltering(gFilterHandle);

    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(gServerPort);
        FltUnregisterFilter(gFilterHandle);
        return status;
    }

    return STATUS_SUCCESS;
}

VOID
ShieldAVUnload(
    FLT_FILTER_UNLOAD_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(Flags);

    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }

    if (gClientPort != NULL) {
        FltCloseClientPort(gFilterHandle, &gClientPort);
        gClientPort = NULL;
    }

    if (gFilterHandle != NULL) {
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
    }
}

NTSTATUS
ShieldAVConnect(
    PFLT_PORT ClientPort,
    PVOID ServerPortCookie,
    PVOID ConnectionContext,
    ULONG SizeOfContext,
    PVOID *ConnectionPortCookie
)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionPortCookie);

    gClientPort = ClientPort;
    return STATUS_SUCCESS;
}

VOID
ShieldAVDisconnect(
    PVOID ConnectionCookie
)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);

    if (gClientPort != NULL) {
        FltCloseClientPort(gFilterHandle, &gClientPort);
        gClientPort = NULL;
    }
}

NTSTATUS
ShieldAVMessage(
    PVOID ConnectionCookie,
    PVOID InputBuffer,
    ULONG InputBufferSize,
    PVOID OutputBuffer,
    ULONG OutputBufferSize,
    PULONG ReturnOutputBufferLength
)
{
    PSHIELDAV_MESSAGE msg = (PSHIELDAV_MESSAGE)InputBuffer;
    PSHIELDAV_RESPONSE resp = (PSHIELDAV_RESPONSE)OutputBuffer;

    UNREFERENCED_PARAMETER(ConnectionCookie);
    UNREFERENCED_PARAMETER(InputBufferSize);

    if (InputBuffer == NULL || OutputBuffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (msg->Type == MessageScanRequest) {
        resp->Action = ActionAllow;
        resp->Status = STATUS_SUCCESS;

        if (ReturnOutputBufferLength != NULL) {
            *ReturnOutputBufferLength = sizeof(SHIELDAV_RESPONSE);
        }
    }

    return STATUS_SUCCESS;
}

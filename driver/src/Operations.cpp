#include <fltKernel.h>
#include "ShieldAV.h"

CONST FLT_OPERATION_REGISTRATION ShieldAVOperations[] = {
    {
        IRP_MJ_CREATE,
        0,
        ShieldAVPreCreate,
        NULL
    },
    {
        IRP_MJ_WRITE,
        0,
        ShieldAVPreWrite,
        NULL
    },
    {
        IRP_MJ_SET_INFORMATION,
        0,
        ShieldAVPreSetInformation,
        NULL
    },
    { IRP_MJ_OPERATION_END }
};

FLT_PREOP_CALLBACK_STATUS
ShieldAVPreCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext
)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!FLT_IS_IRP_OPERATION(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (Data->Iopb->Parameters.Create.Options >> 24 == FILE_OPEN_BY_FILE_ID) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );

    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (IsHoneyTokenFile(&nameInfo->Name)) {
        if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
            if (Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                FltReleaseFileNameInformation(nameInfo);
                return FLT_PREOP_COMPLETE;
            }
        }
    }

    if (IsProtectedPath(&nameInfo->Name)) {
        if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
            if (Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess & DELETE) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                FltReleaseFileNameInformation(nameInfo);
                return FLT_PREOP_COMPLETE;
            }
        }
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
ShieldAVPreWrite(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext
)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (FltObjects->FileObject == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );

    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (IsHoneyTokenFile(&nameInfo->Name)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_COMPLETE;
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
ShieldAVPreSetInformation(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext
)
{
    FILE_INFORMATION_CLASS infoClass;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    if (infoClass != FileRenameInformation &&
        infoClass != FileRenameInformationEx &&
        infoClass != FileDispositionInformation &&
        infoClass != FileDispositionInformationEx) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );

    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (IsHoneyTokenFile(&nameInfo->Name) || IsProtectedPath(&nameInfo->Name)) {
        if (infoClass == FileRenameInformation || infoClass == FileRenameInformationEx) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            FltReleaseFileNameInformation(nameInfo);
            return FLT_PREOP_COMPLETE;
        }
        if (infoClass == FileDispositionInformation || infoClass == FileDispositionInformationEx) {
            PFILE_DISPOSITION_INFORMATION dispInfo;
            dispInfo = (PFILE_DISPOSITION_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
            if (dispInfo != NULL && dispInfo->DeleteFile) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                FltReleaseFileNameInformation(nameInfo);
                return FLT_PREOP_COMPLETE;
            }
        }
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

BOOLEAN
IsHoneyTokenFile(
    PUNICODE_STRING FileName
)
{
    const WCHAR* honeyNames[] = {
        L"ShieldAV_Honey",
        L"Backup_Secret",
        L".honey",
        NULL
    };

    for (int i = 0; honeyNames[i] != NULL; i++) {
        if (wcsstr(FileName->Buffer, honeyNames[i]) != NULL) {
            return TRUE;
        }
    }

    return FALSE;
}

BOOLEAN
IsProtectedPath(
    PUNICODE_STRING FileName
)
{
    const WCHAR* protectedPaths[] = {
        L"\\Windows\\System32",
        L"\\Program Files",
        NULL
    };

    for (int i = 0; protectedPaths[i] != NULL; i++) {
        if (wcsstr(FileName->Buffer, protectedPaths[i]) != NULL) {
            return TRUE;
        }
    }

    return FALSE;
}

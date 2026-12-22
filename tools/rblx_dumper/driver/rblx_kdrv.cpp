// rblx_kdrv.cpp
// Windows x64 Kernel Driver (kdmapper-compatible: /GS-, no SEH, IoCreateDriver).
// Build via build_drv.ps1 (requires Windows Driver Kit / WDK).

#include <ntifs.h>
#include <ntddk.h>

#include "rblx_kdrv_ioctl.h"

extern "C" {
NTKERNELAPI NTSTATUS NTAPI IoCreateDriver(
    _In_opt_ PUNICODE_STRING DriverName,
    _In_ PDRIVER_INITIALIZE InitializationFunction);

NTKERNELAPI NTSTATUS NTAPI MmCopyVirtualMemory(
    _In_ PEPROCESS SourceProcess,
    _In_ PVOID SourceAddress,
    _In_ PEPROCESS TargetProcess,
    _Out_ PVOID TargetAddress,
    _In_ SIZE_T BufferSize,
    _In_ KPROCESSOR_MODE PreviousMode,
    _Out_ PSIZE_T ReturnSize);

NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(
    _In_ HANDLE ProcessHandle,
    _Inout_ PVOID* BaseAddress,
    _Inout_ PSIZE_T RegionSize,
    _In_ ULONG NewProtect,
    _Out_ PULONG OldProtect);

typedef enum _KAPC_ENVIRONMENT {
    OriginalApcEnvironment,
    AttachedApcEnvironment,
    CurrentApcEnvironment,
    InsertApcEnvironment
} KAPC_ENVIRONMENT;

typedef VOID (NTAPI *PKNORMAL_ROUTINE)(
    _In_opt_ PVOID NormalContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2);

typedef VOID (NTAPI *PKKERNEL_ROUTINE)(
    _In_ struct _KAPC* Apc,
    _Inout_ PKNORMAL_ROUTINE* NormalRoutine,
    _Inout_ PVOID* NormalContext,
    _Inout_ PVOID* SystemArgument1,
    _Inout_ PVOID* SystemArgument2);

typedef VOID (NTAPI *PKRUNDOWN_ROUTINE)(_In_ struct _KAPC* Apc);

NTKERNELAPI VOID NTAPI KeInitializeApc(
    _Out_ PRKAPC Apc,
    _In_ PRKTHREAD Thread,
    _In_ KAPC_ENVIRONMENT Environment,
    _In_ PKKERNEL_ROUTINE KernelRoutine,
    _In_opt_ PKRUNDOWN_ROUTINE RundownRoutine,
    _In_opt_ PKNORMAL_ROUTINE NormalRoutine,
    _In_ KPROCESSOR_MODE ApcMode,
    _In_opt_ PVOID NormalContext);

NTKERNELAPI BOOLEAN NTAPI KeInsertQueueApc(
    _Inout_ PRKAPC Apc,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2,
    _In_ KPRIORITY Increment);

NTKERNELAPI VOID NTAPI ObMakeTemporaryObject(_In_ PVOID Object);
}

static PDRIVER_OBJECT g_driver_obj = nullptr;
static PDEVICE_OBJECT g_device_obj = nullptr;

#ifndef PAGE_EXECUTE_READ
#define PAGE_EXECUTE_READ 0x20
#endif
#ifndef PAGE_READONLY
#define PAGE_READONLY 0x02
#endif

static NTSTATUS handle_create_close(PDEVICE_OBJECT, PIRP irp) {
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS handle_dump_page(const RblxDumpPageReq* req, RblxDumpPageResp* resp) {
    RtlZeroMemory(resp, sizeof(*resp));
    resp->status_tag = 2;

    if (!req->pid || !req->page_va || req->size == 0 || req->size > 4096) {
        return STATUS_INVALID_PARAMETER;
    }

    PEPROCESS target = nullptr;
    NTSTATUS st = PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(req->pid), &target);
    if (!NT_SUCCESS(st) || !target) {
        return st;
    }

    SIZE_T copied = 0;
    st = MmCopyVirtualMemory(
        target,
        reinterpret_cast<PVOID>(req->page_va),
        PsGetCurrentProcess(),
        resp->data,
        req->size,
        KernelMode,
        &copied);

    if (NT_SUCCESS(st) && copied > 0) {
        resp->status_tag = 0;
        resp->bytes_read = static_cast<unsigned int>(copied);
        ObDereferenceObject(target);
        return STATUS_SUCCESS;
    }

    if (req->allow_unprotect) {
        KAPC_STATE apc{};
        KeStackAttachProcess(target, &apc);

        PVOID prot_base = reinterpret_cast<PVOID>(req->page_va);
        SIZE_T prot_size = req->size;
        ULONG old_prot = 0;

        NTSTATUS pst = ZwProtectVirtualMemory(
            ZwCurrentProcess(), &prot_base, &prot_size, PAGE_EXECUTE_READ, &old_prot);
        if (!NT_SUCCESS(pst)) {
            prot_base = reinterpret_cast<PVOID>(req->page_va);
            prot_size = req->size;
            pst = ZwProtectVirtualMemory(
                ZwCurrentProcess(), &prot_base, &prot_size, PAGE_READONLY, &old_prot);
        }

        if (NT_SUCCESS(pst)) {
            copied = 0;
            st = MmCopyVirtualMemory(
                target,
                reinterpret_cast<PVOID>(req->page_va),
                PsGetCurrentProcess(),
                resp->data,
                req->size,
                KernelMode,
                &copied);

            ULONG dummy = 0;
            prot_base = reinterpret_cast<PVOID>(req->page_va);
            prot_size = req->size;
            ZwProtectVirtualMemory(
                ZwCurrentProcess(), &prot_base, &prot_size, old_prot, &dummy);

            if (NT_SUCCESS(st) && copied > 0) {
                resp->status_tag = 1;
                resp->bytes_read = static_cast<unsigned int>(copied);
            }
        }

        KeUnstackDetachProcess(&apc);
    }

    ObDereferenceObject(target);
    return STATUS_SUCCESS;
}

static NTSTATUS handle_read_mem(const RblxReadMemReq* req, PVOID out_buf, ULONG out_len, ULONG_PTR* info) {
    *info = 0;
    if (!req->pid || !req->address || req->size == 0 || req->size > out_len) {
        return STATUS_INVALID_PARAMETER;
    }

    PEPROCESS target = nullptr;
    NTSTATUS st = PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(req->pid), &target);
    if (!NT_SUCCESS(st) || !target) {
        return st;
    }

    SIZE_T copied = 0;
    st = MmCopyVirtualMemory(
        target,
        reinterpret_cast<PVOID>(req->address),
        PsGetCurrentProcess(),
        out_buf,
        static_cast<SIZE_T>(req->size),
        KernelMode,
        &copied);

    ObDereferenceObject(target);
    if (NT_SUCCESS(st)) {
        *info = copied;
    }
    return st;
}

static VOID NTAPI apc_kernel_cleanup(
    PKAPC apc,
    PKNORMAL_ROUTINE*,
    PVOID*,
    PVOID*,
    PVOID*) {
    ExFreePoolWithTag(apc, 'xlbR');
}

static VOID NTAPI apc_rundown_cleanup(PKAPC apc) {
    ExFreePoolWithTag(apc, 'xlbR');
}

static NTSTATUS handle_queue_user_apc(const RblxQueueApcReq* req) {
    if (!req->tid || !req->normal_routine) {
        return STATUS_INVALID_PARAMETER;
    }

    PETHREAD ethread = nullptr;
    NTSTATUS st = PsLookupThreadByThreadId(reinterpret_cast<HANDLE>(req->tid), &ethread);
    if (!NT_SUCCESS(st) || !ethread) {
        return st;
    }

    PKAPC apc = reinterpret_cast<PKAPC>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KAPC), 'xlbR'));
    if (!apc) {
        ObDereferenceObject(ethread);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    KeInitializeApc(
        apc,
        reinterpret_cast<PRKTHREAD>(ethread),
        OriginalApcEnvironment,
        apc_kernel_cleanup,
        apc_rundown_cleanup,
        reinterpret_cast<PKNORMAL_ROUTINE>(req->normal_routine),
        UserMode,
        reinterpret_cast<PVOID>(req->normal_context));

    BOOLEAN ok = KeInsertQueueApc(
        apc,
        reinterpret_cast<PVOID>(req->system_arg1),
        nullptr,
        0);
    if (!ok) {
        ExFreePoolWithTag(apc, 'xlbR');
    }

    ObDereferenceObject(ethread);
    return ok ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static NTSTATUS handle_ioctl(PDEVICE_OBJECT, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    const ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    const ULONG in_len = sp->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG out_len = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;

    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    if (code == IOCTL_RBLX_PING) {
        if (out_len >= sizeof(RblxPingOut) && buf) {
            auto* out = reinterpret_cast<RblxPingOut*>(buf);
            out->magic = 0x5242584B; // "RBXK"
            out->version = 1;
            info = sizeof(RblxPingOut);
            st = STATUS_SUCCESS;
        } else {
            st = STATUS_BUFFER_TOO_SMALL;
        }
    } else if (code == IOCTL_RBLX_DUMP_PAGE) {
        if (in_len >= sizeof(RblxDumpPageReq) && out_len >= sizeof(RblxDumpPageResp) && buf) {
            RblxDumpPageReq req_copy = *reinterpret_cast<const RblxDumpPageReq*>(buf);
            st = handle_dump_page(&req_copy, reinterpret_cast<RblxDumpPageResp*>(buf));
            if (NT_SUCCESS(st)) info = sizeof(RblxDumpPageResp);
        } else {
            st = STATUS_BUFFER_TOO_SMALL;
        }
    } else if (code == IOCTL_RBLX_READ_MEM) {
        if (in_len >= sizeof(RblxReadMemReq) && buf) {
            RblxReadMemReq req_copy = *reinterpret_cast<const RblxReadMemReq*>(buf);
            st = handle_read_mem(&req_copy, buf, out_len, &info);
        } else {
            st = STATUS_BUFFER_TOO_SMALL;
        }
    } else if (code == IOCTL_RBLX_QUEUE_USER_APC) {
        if (in_len >= sizeof(RblxQueueApcReq) && buf) {
            RblxQueueApcReq req_copy = *reinterpret_cast<const RblxQueueApcReq*>(buf);
            st = handle_queue_user_apc(&req_copy);
        } else {
            st = STATUS_BUFFER_TOO_SMALL;
        }
    } else if (code == IOCTL_RBLX_UNLOAD) {
        UNICODE_STRING sym;
        RtlInitUnicodeString(&sym, RBLX_KDRV_SYMLINK_NAME);
        IoDeleteSymbolicLink(&sym);
        if (g_device_obj) {
            IoDeleteDevice(g_device_obj);
            g_device_obj = nullptr;
        }
        if (g_driver_obj) {
            ObMakeTemporaryObject(g_driver_obj);
            g_driver_obj = nullptr;
        }
        st = STATUS_SUCCESS;
    }

    irp->IoStatus.Status = st;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

static VOID driver_unload(PDRIVER_OBJECT drv_obj) {
    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, RBLX_KDRV_SYMLINK_NAME);
    IoDeleteSymbolicLink(&sym);
    if (drv_obj->DeviceObject) {
        IoDeleteDevice(drv_obj->DeviceObject);
    }
}

static NTSTATUS RealDriverEntry(PDRIVER_OBJECT drv_obj, PUNICODE_STRING) {
    UNICODE_STRING dev_name;
    UNICODE_STRING sym_name;
    RtlInitUnicodeString(&dev_name, RBLX_KDRV_DEVICE_NAME);
    RtlInitUnicodeString(&sym_name, RBLX_KDRV_SYMLINK_NAME);

    PDEVICE_OBJECT dev_obj = nullptr;
    NTSTATUS st = IoCreateDevice(
        drv_obj, 0, &dev_name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &dev_obj);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    st = IoCreateSymbolicLink(&sym_name, &dev_name);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(dev_obj);
        return st;
    }

    g_driver_obj = drv_obj;
    g_device_obj = dev_obj;

    drv_obj->MajorFunction[IRP_MJ_CREATE] = handle_create_close;
    drv_obj->MajorFunction[IRP_MJ_CLOSE] = handle_create_close;
    drv_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = handle_ioctl;
    drv_obj->DriverUnload = driver_unload;

    dev_obj->Flags |= DO_BUFFERED_IO;
    dev_obj->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

// kdmapper invokes DriverEntry with DriverObject = NULL; IoCreateDriver creates a valid one.
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT drv_obj, PUNICODE_STRING reg_path) {
    if (drv_obj) {
        return RealDriverEntry(drv_obj, reg_path);
    }
    UNICODE_STRING drv_name;
    RtlInitUnicodeString(&drv_name, RBLX_KDRV_DRIVER_NAME);
    return IoCreateDriver(&drv_name, RealDriverEntry);
}

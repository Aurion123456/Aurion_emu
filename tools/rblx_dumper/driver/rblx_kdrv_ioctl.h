// rblx_kdrv_ioctl.h
// Shared IOCTL definitions between rblx_kdrv.sys (kdmapper-compatible) and rblx_dumper.exe.
#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#include <cstdint>
#endif

#define RBLX_KDRV_DEVICE_NAME     L"\\Device\\RblxDumpDrv"
#define RBLX_KDRV_SYMLINK_NAME    L"\\DosDevices\\RblxDumpDrv"
#define RBLX_KDRV_USER_PATH       L"\\\\.\\RblxDumpDrv"
#define RBLX_KDRV_DRIVER_NAME     L"\\Driver\\RblxDumpDrv"

#define FILE_DEVICE_RBLX_DUMP     0x8000

#define IOCTL_RBLX_PING       CTL_CODE(FILE_DEVICE_RBLX_DUMP, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RBLX_READ_MEM   CTL_CODE(FILE_DEVICE_RBLX_DUMP, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RBLX_DUMP_PAGE       CTL_CODE(FILE_DEVICE_RBLX_DUMP, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RBLX_QUEUE_USER_APC  CTL_CODE(FILE_DEVICE_RBLX_DUMP, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RBLX_UNLOAD          CTL_CODE(FILE_DEVICE_RBLX_DUMP, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 8)
struct RblxPingOut {
    unsigned int magic;
    unsigned int version;
};

struct RblxReadMemReq {
    unsigned long long pid;
    unsigned long long address;
    unsigned long long size;
};

struct RblxDumpPageReq {
    unsigned long long pid;
    unsigned long long page_va;
    unsigned int size; // <= 4096
    unsigned int allow_unprotect;
};

struct RblxDumpPageResp {
    unsigned int status_tag; // 0 = direct, 1 = unprotected, 2 = failed
    unsigned int bytes_read;
    unsigned char data[4096];
};

struct RblxQueueApcReq {
    unsigned long long tid;
    unsigned long long normal_routine;
    unsigned long long normal_context;
    unsigned long long system_arg1;
};
#pragma pack(pop)

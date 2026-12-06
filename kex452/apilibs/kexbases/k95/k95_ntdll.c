/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  NTDLL functions Windows 98 added (see k95.h). On 98 the power functions call into the VxDs of 98's power
 *  management (ACPI/OnNow); Windows 95 has none, so they report STATUS_NOT_IMPLEMENTED - not a failing stub's 0,
 *  which would mean STATUS_SUCCESS. RtlNtStatusToDosError translates like KERNEL32's K32_RtlNtStatusToDosError
 *  (common/k95imp.c).
 */
#include "k95.h"

#define K95_STATUS_NOT_IMPLEMENTED ((LONG) 0xC0000002)

extern "C" ULONG WINAPI K32_RtlNtStatusToDosError(LONG) __asm__("_K32_RtlNtStatusToDosError@4");

K95API("NTDLL", ULONG, RtlNtStatusToDosError, 4, (LONG Status))
{
	return K32_RtlNtStatusToDosError(Status);
}

K95API("NTDLL", LONG, NtPowerInformation, 20, (int InformationLevel, PVOID InputBuffer, ULONG InputBufferLength,
		PVOID OutputBuffer, ULONG OutputBufferLength))
{
	return K95_STATUS_NOT_IMPLEMENTED;
}

K95API("NTDLL", LONG, NtInitiatePowerAction, 16, (int SystemAction, int MinSystemState, ULONG Flags, BOOLEAN Asynchronous))
{
	return K95_STATUS_NOT_IMPLEMENTED;
}

K95API("NTDLL", LONG, NtSetSystemPowerState, 12, (int SystemAction, int MinSystemState, ULONG Flags))
{
	return K95_STATUS_NOT_IMPLEMENTED;
}

K95API("NTDLL", LONG, NtRequestWakeupLatency, 4, (int latency))
{
	return K95_STATUS_NOT_IMPLEMENTED;
}

K95API("NTDLL", LONG, NtCreateFile, 44, (PHANDLE FileHandle, ULONG DesiredAccess, PVOID ObjectAttributes, PVOID IoStatusBlock,
		PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition,
		ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength))
{
	return K95_STATUS_NOT_IMPLEMENTED;
}

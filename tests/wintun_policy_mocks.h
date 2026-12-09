#pragma once
// Injected native calls for the actual patched Wintun C sources. No adapters,
// registry/network configuration, driver installation or external traffic.
#include <Windows.h>
#include <winternl.h>
#include <SetupAPI.h>
#include <cfgmgr32.h>
#include <swdevice.h>
#include <devquery.h>
#include "adapter.h"
#include "driver.h"
#include "main.h"
#include "namespace.h"
#include "resource.h"
#include "nci.h"

HDEVINFO WINAPI TestGetClassDevs(const GUID *, PCWSTR, HWND, DWORD, HDEVINFO, PCWSTR, PVOID);
HDEVINFO WINAPI TestCreateDeviceInfoList(const GUID *, HWND, PCWSTR, PVOID);
BOOL WINAPI TestCreateDeviceInfo(HDEVINFO, PCWSTR, const GUID *, PCWSTR, HWND, DWORD, PSP_DEVINFO_DATA);
BOOL WINAPI TestSetDeviceRegistryProperty(HDEVINFO, PSP_DEVINFO_DATA, DWORD, const BYTE *, DWORD);
BOOL WINAPI TestBuildDriverInfoList(HDEVINFO, PSP_DEVINFO_DATA, DWORD);
BOOL WINAPI TestEnumDriverInfo(HDEVINFO, PSP_DEVINFO_DATA, DWORD, DWORD, PSP_DRVINFO_DATA_W);
BOOL WINAPI TestDestroyDriverInfoList(HDEVINFO, PSP_DEVINFO_DATA, DWORD);
BOOL WINAPI TestDestroyDeviceInfoList(HDEVINFO);
BOOL WINAPI TestSetClassInstallParams(HDEVINFO, PSP_DEVINFO_DATA, PSP_CLASSINSTALL_HEADER, DWORD);
BOOL WINAPI TestCallClassInstaller(DI_FUNCTION, HDEVINFO, PSP_DEVINFO_DATA);
BOOL WINAPI TestCopyOEMInf(PCWSTR, PCWSTR, DWORD, DWORD, PWSTR, DWORD, PDWORD, PWSTR *);
BOOL WINAPI TestUninstallOEMInf(PCWSTR, DWORD, PVOID);
VOID WINAPI TestSwDeviceClose(HSWDEVICE);
BOOL WINAPI TestDeleteFile(PCWSTR);
BOOL WINAPI TestRemoveDirectory(PCWSTR);
BOOL WINAPI TestQueueUserWorkItem(LPTHREAD_START_ROUTINE, PVOID, ULONG);
DWORD WINAPI TestSetConnectionName(const GUID *, LPCWSTR);

#define NciSetConnectionName TestSetConnectionName

#define SetupDiGetClassDevsExW TestGetClassDevs
#define SetupDiCreateDeviceInfoListExW TestCreateDeviceInfoList
#define SetupDiCreateDeviceInfoW TestCreateDeviceInfo
#define SetupDiSetDeviceRegistryPropertyW TestSetDeviceRegistryProperty
#define SetupDiBuildDriverInfoList TestBuildDriverInfoList
#define SetupDiEnumDriverInfoW TestEnumDriverInfo
#define SetupDiDestroyDriverInfoList TestDestroyDriverInfoList
#define SetupDiDestroyDeviceInfoList TestDestroyDeviceInfoList
#define SetupDiSetClassInstallParamsW TestSetClassInstallParams
#define SetupDiCallClassInstaller TestCallClassInstaller
#define SetupCopyOEMInfW TestCopyOEMInf
#define SetupUninstallOEMInfW TestUninstallOEMInf
#define SwDeviceClose TestSwDeviceClose
#define DeleteFileW TestDeleteFile
#define RemoveDirectoryW TestRemoveDirectory
#define QueueUserWorkItem TestQueueUserWorkItem

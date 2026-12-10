#pragma once
// Injected native calls for the actual patched Wintun C sources. No adapters,
// registry/network configuration, driver installation or external traffic.
#include <Windows.h>
#include <winternl.h>
#include <SetupAPI.h>
#include <cfgmgr32.h>
#include <swdevice.h>
#include <devquery.h>
#include <newdev.h>
#include <devpkey.h>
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
BOOL WINAPI TestEnumDeviceInfo(HDEVINFO, DWORD, PSP_DEVINFO_DATA);
BOOL WINAPI TestGetDeviceRegistryProperty(HDEVINFO, PSP_DEVINFO_DATA, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
BOOL WINAPI TestGetDeviceProperty(HDEVINFO, PSP_DEVINFO_DATA, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, DWORD, PDWORD, DWORD);
BOOL WINAPI TestGetDeviceInstallParams(HDEVINFO, PSP_DEVINFO_DATA, PSP_DEVINSTALL_PARAMS_W);
BOOL WINAPI TestSetDeviceInstallParams(HDEVINFO, PSP_DEVINFO_DATA, PSP_DEVINSTALL_PARAMS_W);
CONFIGRET WINAPI TestGetDevNodeStatus(PULONG, PULONG, DEVINST, ULONG);
BOOL WINAPI TestInstallDevice(HWND, HDEVINFO, PSP_DEVINFO_DATA, PSP_DRVINFO_DATA_W, DWORD, PBOOL);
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
#define SetupDiEnumDeviceInfo TestEnumDeviceInfo
#define SetupDiGetDeviceRegistryPropertyW TestGetDeviceRegistryProperty
#define SetupDiGetDevicePropertyW TestGetDeviceProperty
#define SetupDiGetDeviceInstallParamsW TestGetDeviceInstallParams
#define SetupDiSetDeviceInstallParamsW TestSetDeviceInstallParams
#define CM_Get_DevNode_Status TestGetDevNodeStatus
#define DiInstallDevice TestInstallDevice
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

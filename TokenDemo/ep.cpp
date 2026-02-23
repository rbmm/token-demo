#include "stdafx.h"

_NT_BEGIN

int ShowErrorBox(HWND hwnd, HRESULT dwError, PCWSTR lpCaption);

EXTERN_C
NTSYSCALLAPI
NTSTATUS
NTAPI
NtCreateToken(
	_Out_ PHANDLE  	TokenHandle,
	_In_ ACCESS_MASK  	DesiredAccess,
	_In_opt_ POBJECT_ATTRIBUTES  	ObjectAttributes,
	_In_ TOKEN_TYPE  	TokenType,
	_In_ PLUID  	AuthenticationId,
	_In_ PLARGE_INTEGER  	ExpirationTime,
	_In_ PTOKEN_USER  	User,
	_In_ PTOKEN_GROUPS  	Groups,
	_In_ PTOKEN_PRIVILEGES  	Privileges,
	_In_opt_ PTOKEN_OWNER  	Owner,
	_In_ PTOKEN_PRIMARY_GROUP  	PrimaryGroup,
	_In_opt_ PTOKEN_DEFAULT_DACL  	DefaultDacl,
	_In_ PTOKEN_SOURCE  	TokenSource
);

#define BEGIN_SID(Sid, n, a, Rid) static const union { SID Sid; struct : public SID { DWORD SubAuthority[n - 1]; } RANDOM_NAME = {{SID_REVISION, n, a, {Rid}},{
#define END_SID }};};

NTSTATUS RtlRevertToSelf()
{
	HANDLE hToken = 0;
	return NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &hToken, sizeof(hToken));
}

HRESULT GetLastHresult(ULONG dwError = GetLastError())
{
	NTSTATUS status = RtlGetLastNtStatus();

	return RtlNtStatusToDosErrorNoTeb(status) == dwError ? HRESULT_FROM_NT(status) : HRESULT_FROM_WIN32(dwError);
}

SECURITY_QUALITY_OF_SERVICE _S_sqos = {
	sizeof(_S_sqos), SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE
};

OBJECT_ATTRIBUTES _S_oa = { sizeof(_S_oa), 0, 0, 0, 0, &_S_sqos };

NTSTATUS Impersonate(PVOID buf, const TOKEN_PRIVILEGES* RequiredSet)
{
	NTSTATUS status;

	union {
		PVOID pv;
		PBYTE pb;
		PSYSTEM_PROCESS_INFORMATION pspi;
	};

	pv = buf;
	ULONG NextEntryOffset = 0;

	do
	{
		pb += NextEntryOffset;

		HANDLE hProcess, hToken, hNewToken;

		CLIENT_ID ClientId = { pspi->UniqueProcessId };

		if (ClientId.UniqueProcess)
		{
			if (0 <= NtOpenProcess(&hProcess, PROCESS_QUERY_LIMITED_INFORMATION, &_S_oa, &ClientId))
			{
				status = NtOpenProcessToken(hProcess, TOKEN_DUPLICATE, &hToken);

				NtClose(hProcess);

				if (0 <= status)
				{
					status = NtDuplicateToken(hToken, TOKEN_ADJUST_PRIVILEGES | TOKEN_IMPERSONATE,
						&_S_oa, FALSE, TokenImpersonation, &hNewToken);

					NtClose(hToken);

					if (0 <= status)
					{
						status = NtAdjustPrivilegesToken(hNewToken, FALSE, const_cast<PTOKEN_PRIVILEGES>(RequiredSet), 0, 0, 0);

						if (STATUS_SUCCESS == status)
						{
							status = NtSetInformationThread(NtCurrentThread(), ThreadImpersonationToken, &hNewToken, sizeof(hNewToken));
						}

						NtClose(hNewToken);

						if (STATUS_SUCCESS == status)
						{
							return STATUS_SUCCESS;
						}
					}
				}
			}
		}

	} while (NextEntryOffset = pspi->NextEntryOffset);

	return STATUS_UNSUCCESSFUL;
}

NTSTATUS Impersonate(_In_ const TOKEN_PRIVILEGES* RequiredSet)
{
	NTSTATUS status;

	ULONG cb = 0x40000;

	do
	{
		status = STATUS_INSUFFICIENT_RESOURCES;

		if (PBYTE buf = new BYTE[cb += PAGE_SIZE])
		{
			if (0 <= (status = NtQuerySystemInformation(SystemProcessInformation, buf, cb, &cb)))
			{
				status = Impersonate(buf, RequiredSet);

				if (status == STATUS_INFO_LENGTH_MISMATCH)
				{
					status = STATUS_UNSUCCESSFUL;
				}
			}

			delete[] buf;
		}

	} while (status == STATUS_INFO_LENGTH_MISMATCH);

	return status;
}

NTSTATUS CreateToken(_Out_ PHANDLE TokenHandle,
	_In_ PTOKEN_USER User,
	_In_ PSID_AND_ATTRIBUTES Group,
	_In_ PLUID AuthenticationId,
	_In_ ULONG SessionId = RtlGetCurrentPeb()->SessionId)
{
	BEGIN_PRIVILEGES(Privileges, 9)
		LAA(SE_ASSIGNPRIMARYTOKEN_PRIVILEGE),
		LAA(SE_CREATE_TOKEN_PRIVILEGE),
		LAA(SE_TCB_PRIVILEGE),
		LAA(SE_SECURITY_PRIVILEGE),
		LAA(SE_TAKE_OWNERSHIP_PRIVILEGE),
		LAA(SE_BACKUP_PRIVILEGE),
		LAA(SE_RESTORE_PRIVILEGE),
		LAA(SE_CHANGE_NOTIFY_PRIVILEGE),
		LAA(SE_IMPERSONATE_PRIVILEGE),
		END_PRIVILEGES

		BEGIN_SID(TrustedInstallerSid, SECURITY_SERVICE_ID_RID_COUNT, SECURITY_NT_AUTHORITY, SECURITY_SERVICE_ID_BASE_RID)
		SECURITY_TRUSTED_INSTALLER_RID1,
		SECURITY_TRUSTED_INSTALLER_RID2,
		SECURITY_TRUSTED_INSTALLER_RID3,
		SECURITY_TRUSTED_INSTALLER_RID4,
		SECURITY_TRUSTED_INSTALLER_RID5,
		END_SID

		BEGIN_SID(Administrators, 2, SECURITY_NT_AUTHORITY, SECURITY_BUILTIN_DOMAIN_RID)
		DOMAIN_ALIAS_RID_ADMINS,
		END_SID;

	SID SYSTEM = { SID_REVISION, 1, SECURITY_NT_AUTHORITY, { SECURITY_LOCAL_SYSTEM_RID } };
	SID Everyone = { SID_REVISION, 1, SECURITY_WORLD_SID_AUTHORITY, { SECURITY_WORLD_RID } };

	SID Label = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { SECURITY_MANDATORY_SYSTEM_RID } };

	struct {
		ULONG GroupCount;
		SID_AND_ATTRIBUTES Groups[6];
	} Groups = {
		6, {
			{ const_cast<SID*>(&TrustedInstallerSid), SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT },
			{ &SYSTEM, SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_OWNER },
			{ &Everyone, SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT },
			{ const_cast<SID*>(&Administrators), SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT },
			{ &Label, SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED },
			*Group
		}
	};

	TOKEN_DEFAULT_DACL DefaultDacl = {};
	TOKEN_OWNER Owner = { &SYSTEM };
	TOKEN_PRIMARY_GROUP PrimaryGroup = { const_cast<SID*>(&TrustedInstallerSid) };
	LARGE_INTEGER ExpirationTime = { MAXULONG, MAXLONG };
	TOKEN_SOURCE TokenSource = { { '*', 'S', 'Y', 'S', 'T', 'E', 'M', '*' } };

	NTSTATUS status;
	HANDLE hToken;

	if (0 <= (status = NtCreateToken(&hToken, TOKEN_ALL_ACCESS, &_S_oa, TokenPrimary, AuthenticationId,
		&ExpirationTime, User, (PTOKEN_GROUPS)&Groups,
		const_cast<PTOKEN_PRIVILEGES>(&Privileges), &Owner, &PrimaryGroup, &DefaultDacl, &TokenSource)))
	{
		if (0 <= (status = NtSetInformationToken(hToken, TokenSessionId, &SessionId, sizeof(SessionId))))
		{
			*TokenHandle = hToken;
			return STATUS_SUCCESS;
		}
		NtClose(hToken);
	}

	return status;
}

extern const volatile UCHAR guz = 0;

NTSTATUS demo(_In_ PCWSTR lpApplicationName, _In_ PWSTR lpCommandLine, _Out_ PCWSTR& msg)
{
	HANDLE hToken;
	NTSTATUS status;
	msg = L"OpenToken";
	if (0 <= (status = NtOpenProcessToken(NtCurrentProcess(), TOKEN_QUERY, &hToken)))
	{
		ULONG cb = 0, rcb = sizeof(TOKEN_USER) + SECURITY_SID_SIZE(2 + SECURITY_NT_NON_UNIQUE_SUB_AUTH_COUNT);
		TOKEN_STATISTICS ts;
		msg = L"QueryToken";
		if (0 <= (status = NtQueryInformationToken(hToken, TokenStatistics, &ts, sizeof(ts), &ts.DynamicCharged)))
		{
			union {
				PTOKEN_USER ptu;
				PTOKEN_GROUPS ptg;
				PVOID buf;
			};
			PTOKEN_USER User = 0;
			PVOID stack = alloca(guz);
			do
			{
				if (cb < rcb)
				{
					cb = RtlPointerToOffset(buf = alloca(rcb - cb), stack);
				}

				status = NtQueryInformationToken(hToken, TokenUser, buf, cb, &rcb);

			} while (STATUS_BUFFER_TOO_SMALL == status);

			if (0 <= status)
			{
				cb = 0, rcb = sizeof(TOKEN_GROUPS) + SECURITY_SID_SIZE(SECURITY_LOGON_IDS_RID_COUNT), User = ptu, stack = User;
				do
				{
					if (cb < rcb)
					{
						cb = RtlPointerToOffset(buf = alloca(rcb - cb), stack);
					}

					status = NtQueryInformationToken(hToken, TokenLogonSid, buf, cb, &rcb);

				} while (STATUS_BUFFER_TOO_SMALL == status);
			}

			NtClose(hToken);

			if (0 <= status)
			{
				status = STATUS_NOT_FOUND;

				if (ULONG GroupCount = ptg->GroupCount)
				{
					PSID_AND_ATTRIBUTES Group = ptg->Groups;
					do
					{
						if (Group->Attributes & SE_GROUP_LOGON_ID)
						{
							BEGIN_PRIVILEGES(tp_ct, 4)
								LAA(SE_CREATE_TOKEN_PRIVILEGE),
								LAA(SE_ASSIGNPRIMARYTOKEN_PRIVILEGE),
								LAA(SE_INCREASE_QUOTA_PRIVILEGE),
								LAA(SE_TCB_PRIVILEGE),
							END_PRIVILEGES;

							msg = L"Impersonate";
							if (0 <= (status = Impersonate(&tp_ct)))
							{
								STARTUPINFOW si = { sizeof(si) };
								PROCESS_INFORMATION pi;
								msg = L"CreateToken";
								if (0 <= (status = CreateToken(&hToken, User, Group, &ts.AuthenticationId)))
								{
									msg = L"CreateProcess";
									if (CreateProcessAsUserW(hToken, lpApplicationName, lpCommandLine, 
										0, 0, 0, 0, 0, 0, &si, &pi))
									{
										NtClose(pi.hThread);
										NtClose(pi.hProcess);
									}
									else
									{
										status = GetLastHresult();
									}
									NtClose(hToken);
								}
								RtlRevertToSelf();
							}

							break;
						}
					} while (Group++, --GroupCount);
				}
			}
		}
	}

	return status;
}

void WINAPI ep(void*)
{
	PCWSTR msg = L"command line: *app*[cmd]";
	NTSTATUS status = STATUS_INVALID_PARAMETER;
	if (PWSTR lpApplicationName = wcschr(GetCommandLineW(), '*'))
	{
		if (PWSTR lpCommandLine = wcschr(++lpApplicationName, '*'))
		{
			*lpCommandLine++ = 0;
			status = demo(lpApplicationName, lpCommandLine, msg);
		}
	}
	ExitProcess(ShowErrorBox(0, status, msg));
}

_NT_END
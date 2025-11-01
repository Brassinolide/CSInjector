#include <array>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <windows.h>

#define CSGO_TITLE L"Counter-Strike: Global Offensive - Direct3D 9"

#define CS2_TITLE L"Counter-Strike 2"
#define CS2_CLASS L"SDL_app"

static HANDLE open_cs_process() noexcept {
#ifdef _WIN64
	HWND hWnd = FindWindowW(CS2_CLASS, CS2_TITLE);
#else
	HWND hWnd = FindWindowW(0, CSGO_TITLE);
#endif

	if (!hWnd) {
		return 0;
	}

	DWORD pid{};
	if (!GetWindowThreadProcessId(hWnd, &pid)) {
		return 0;
	}

	return OpenProcess(PROCESS_ALL_ACCESS, false, pid);
}

static std::wstring select_dll() noexcept {
	OPENFILENAMEW ofn{ sizeof(ofn) };
	wchar_t szFile[MAX_PATH]{};
	ofn.hwndOwner = 0;
	ofn.lpstrFile = szFile;
	ofn.lpstrFile[0] = L'\0';
	ofn.nMaxFile = sizeof(szFile) / sizeof(wchar_t);
	ofn.lpstrFilter = L"DLL File\0*.dll";
	ofn.nFilterIndex = 1;
	ofn.lpstrFileTitle = 0;
	ofn.nMaxFileTitle = 0;
	ofn.lpstrInitialDir = 0;
	ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;
	if (GetOpenFileNameW(&ofn)) {
		return std::wstring(ofn.lpstrFile);
	}
	else {
		return {};
	}
}

static FARPROC get_proc_address(const wchar_t* library, const char* proc) noexcept {
	HMODULE hModule = GetModuleHandleW(library);

	if (!hModule) {
		hModule = LoadLibraryW(library);

		if (!hModule) {
			return 0;
		}
	}

	return GetProcAddress(hModule, proc);
}

class VACInlineHookBypass {
public:
	VACInlineHookBypass(HANDLE hProcess) :hProcess_(hProcess) {}

	bool clear_vac_inline_hook() noexcept {
		auto clear_inline_hook = [&](const wchar_t* library, const char* proc) noexcept -> bool {
			FARPROC proc_address = get_proc_address(library, proc);
			if (!proc_address) {
				return false;
			}

			uint8_t original_bytes[6]{};
			memcpy(original_bytes, proc_address, sizeof(original_bytes));

			uint8_t hook_bytes[6]{};
			if (!ReadProcessMemory(hProcess_, proc_address, hook_bytes, sizeof(hook_bytes), 0)) {
				return false;
			}
			
			if (!WriteProcessMemory(hProcess_, proc_address, original_bytes, sizeof(original_bytes), 0)) {
				return false;
			}

			InlineHookRecord record{
				.hook_bytes = std::to_array(hook_bytes),
				.library = library,
				.proc = proc,
			};

			inline_hook_records_.push_back(std::move(record));

			return true;
		};

		bool success = true;

		success &= clear_inline_hook(L"kernel32", "LoadLibraryA");
		success &= clear_inline_hook(L"kernel32", "LoadLibraryW");
		success &= clear_inline_hook(L"kernel32", "LoadLibraryExA");
		success &= clear_inline_hook(L"kernel32", "LoadLibraryExW");

		success &= clear_inline_hook(L"kernel32", "FreeLibrary");

		success &= clear_inline_hook(L"kernel32", "VirtualAlloc");
		success &= clear_inline_hook(L"kernel32", "VirtualAllocEx");

		success &= clear_inline_hook(L"kernel32", "VirtualProtect");
		success &= clear_inline_hook(L"kernel32", "VirtualProtectEx");

		success &= clear_inline_hook(L"kernel32", "CreateProcessA");
		success &= clear_inline_hook(L"kernel32", "CreateProcessW");

		success &= clear_inline_hook(L"ntdll", "LdrLoadDll");
		success &= clear_inline_hook(L"ntdll", "NtOpenFile");

		success &= clear_inline_hook(L"KernelBase", "ResumeThread");

		return success;
	}

	bool restore_vac_inline_hook() noexcept {
		bool success = true;
		for (const auto& record : inline_hook_records_) {
			FARPROC proc_address = get_proc_address(record.library, record.proc);
			if (!proc_address) {
				success = false;
				continue;
			}

			success &= WriteProcessMemory(hProcess_, proc_address, record.hook_bytes.data(), record.hook_bytes.size(), 0);
		}
		inline_hook_records_.clear();

		return success;
	}

private:
	struct InlineHookRecord {
		std::array<uint8_t, 6> hook_bytes;
		const wchar_t* library;
		const char* proc;
	};

	std::vector<InlineHookRecord> inline_hook_records_;
	HANDLE hProcess_;
};

static bool remote_inject(HANDLE hProcess, std::wstring_view dll) noexcept {
	size_t bytes_to_write = (dll.size() + 1) * sizeof(wchar_t);

	LPVOID alloc = VirtualAllocEx(hProcess, 0, bytes_to_write, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!alloc) {
		return false;
	}

	if (!WriteProcessMemory(hProcess, alloc, dll.data(), bytes_to_write, 0)) {
		VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
		return false;
	}

	HANDLE hThread = CreateRemoteThread(hProcess, 0, 0, (LPTHREAD_START_ROUTINE)LoadLibraryW, alloc, 0, 0);
	if (!hThread) {
		VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
		return false;
	}

	WaitForSingleObject(hThread, INFINITE);
	CloseHandle(hThread);
	VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);

	return true;
}

int main() {
#ifdef _WIN64
	SetConsoleTitleW(L"CS:2 Injector");
#else
	SetConsoleTitleW(L"CSGO Injector");
#endif

	auto hProcess = open_cs_process();
	if (!hProcess) {
		MessageBoxW(0, L"Please launch the game first", 0, MB_ICONERROR);
		return 1;
	}

	auto dll = select_dll();
	if (dll.empty()) {
		MessageBoxW(0, L"No dll file selected", 0, MB_ICONERROR);
		CloseHandle(hProcess);
		return 1;
	}

	VACInlineHookBypass bypass(hProcess);

	if (!bypass.clear_vac_inline_hook()) {
		MessageBoxW(0, L"Failed to bypass VAC hook\nWe will terminate the process for security reasons", 0, MB_ICONERROR);
		TerminateProcess(hProcess, 1);
		CloseHandle(hProcess);
		return 1;
	}

	if (!remote_inject(hProcess, dll)) {
		MessageBoxW(0, L"Failed to inject dll", 0, MB_ICONWARNING);
	}

	if (!bypass.restore_vac_inline_hook()) {
		MessageBoxW(0, L"Failed to Restore VAC hook\nThis may result in VAC banning", 0, MB_ICONWARNING);
	}

	CloseHandle(hProcess);

	return 0;
}

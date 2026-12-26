/* Lab payload, shared by both native builds. Only reports who loaded the DLL: one line in a marker file. Plain system calls, because it runs inside DllMain.
   With LAB_MARK set (client kit) it writes that file, otherwise a new file in C:\h19lab\marks (endpoint kit). */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
static int lab_try(const char *f, const char *t) {
  HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0); DWORD w; if (h == INVALID_HANDLE_VALUE) return 0;
  WriteFile(h, t, (DWORD)lstrlenA(t), &w, 0); CloseHandle(h); return 1; }
static void lab_mark(HINSTANCE self, const char *kind) {
  char path[600], file[600], line[2000], *sid = 0, mod[600]; BYTE b[256]; DWORD n = 0, pid = GetCurrentProcessId(); HANDLE t = 0; BOOL adm = FALSE; PSID a = 0; int own = 0;
  SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) { if (GetTokenInformation(t, TokenUser, b, sizeof b, &n)) ConvertSidToStringSidA(((TOKEN_USER *)b)->User.Sid, &sid); CloseHandle(t); }
  if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &a)) { CheckTokenMembership(0, a, &adm); FreeSid(a); }
  GetModuleFileNameA(self, mod, sizeof mod); n = GetEnvironmentVariableA("LAB_MARK", path, sizeof path);
  if (!n || n >= sizeof path) { wsprintfA(file, "C:\\h19lab\\adminonly\\dll-%lu.txt", pid); own = lab_try(file, "x"); wsprintfA(path, "C:\\h19lab\\marks\\dll-%lu-%lu.txt", pid, GetTickCount());
    wsprintfA(line, "account=%s;admin=%s;wroteAdminOnly=%s;pid=%lu;how=%s", sid ? sid : "?", adm ? "True" : "False", own ? "True" : "False", pid, kind); }
  else wsprintfA(line, "pid=%lu;how=%s;account=%s;admin=%s", pid, kind, sid ? sid : "?", adm ? "True" : "False");
  lab_try(path, line); if (sid) LocalFree(sid); }

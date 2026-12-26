/* Fallback: a native DLL into which mk.py puts the .NET metadata of a small assembly, so that one file is both. */
#include "mark.h"
#include "meta.h"
__declspec(dllexport) const unsigned char labmeta[META_LEN] = META;
__declspec(dllexport) unsigned int labcor[18] = {72, (5 << 16) | 2, 0, META_LEN, 0 /* flags: not IL only */, 0};
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID p) { if (why == DLL_PROCESS_ATTACH) lab_mark(h, "DllMain, hand-made mixed DLL"); return TRUE; }

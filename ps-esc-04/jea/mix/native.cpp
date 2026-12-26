// native half of the C++/CLI build (compiled without /clr)
#include "mark.h"
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID) { if (why == DLL_PROCESS_ATTACH) lab_mark(h, "DllMain, Microsoft C++/CLI"); return TRUE; }

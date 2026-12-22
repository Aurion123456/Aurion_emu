CXX = cl.exe
AS = ml64.exe
RC = rc.exe
LD = link.exe

OUT_DIR = build
OBJ_DIR = $(OUT_DIR)\obj
DLL = $(OUT_DIR)\RobloxPlayerBeta.dll
TEST_EXE = $(OUT_DIR)\emulator_tests.exe

CXXFLAGS = /nologo /std:c++20 /O2 /MT /EHsc /W4 /WX- /Oy- /D_CRT_SECURE_NO_WARNINGS /Iinclude /Fo"$(OBJ_DIR)\\"
LIBS = kernel32.lib user32.lib advapi32.lib bcrypt.lib iphlpapi.lib ws2_32.lib

HEADERS = \
	include\zstd.hpp \
	include\crypto.hpp \
	include\module_trust.hpp \
	include\config.hpp \
	include\detlog.hpp \
	include\emu_control.hpp \
	include\emu_api.hpp \
	include\hooks.hpp \
	include\hwid.hpp \
	include\image.hpp \
	include\init.hpp \
	include\probes.hpp \
	include\profile.hpp \
	include\services.hpp \
	include\state.hpp \
	include\util.hpp \
	include\violation.hpp \
	include\win.hpp

CORE_OBJS = \
	$(OBJ_DIR)\zstd.obj \
	$(OBJ_DIR)\crypto.obj \
	$(OBJ_DIR)\module_trust.obj \
	$(OBJ_DIR)\config.obj \
	$(OBJ_DIR)\detlog.obj \
	$(OBJ_DIR)\emu_control.obj \
	$(OBJ_DIR)\hooks.obj \
	$(OBJ_DIR)\hwid.obj \
	$(OBJ_DIR)\image.obj \
	$(OBJ_DIR)\init.obj \
	$(OBJ_DIR)\probes.obj \
	$(OBJ_DIR)\profile.obj \
	$(OBJ_DIR)\services.obj \
	$(OBJ_DIR)\state.obj \
	$(OBJ_DIR)\util.obj \
	$(OBJ_DIR)\violation.obj \
	$(OBJ_DIR)\probe_asm.obj

DLL_OBJS = $(CORE_OBJS) $(OBJ_DIR)\dllmain.obj
RES_FILE = $(OBJ_DIR)\resources.res

all: dirs $(DLL)

dirs:
	@if not exist "$(OUT_DIR)" mkdir "$(OUT_DIR)"
	@if not exist "$(OBJ_DIR)" mkdir "$(OBJ_DIR)"

{src}.cpp{$(OBJ_DIR)}.obj::
	$(CXX) $(CXXFLAGS) /c $<

$(CORE_OBJS): $(HEADERS)
$(OBJ_DIR)\dllmain.obj: $(HEADERS)

$(OBJ_DIR)\probe_asm.obj: src\probe_asm.asm
	$(AS) /nologo /c /Fo"$(OBJ_DIR)\probe_asm.obj" src\probe_asm.asm

$(RES_FILE): res\resources.rc res\version.rc assets\payload.zst
	$(RC) /nologo /fo"$(RES_FILE)" res\resources.rc

$(DLL): $(DLL_OBJS) $(RES_FILE)
	$(LD) /nologo /DLL /OUT:"$(DLL)" $(DLL_OBJS) $(RES_FILE) $(LIBS)

test: dirs $(TEST_EXE)
	"$(TEST_EXE)"

$(OBJ_DIR)\test_main.obj: tests\test_main.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) /c tests\test_main.cpp

$(TEST_EXE): $(CORE_OBJS) $(OBJ_DIR)\test_main.obj
	$(LD) /nologo /OUT:"$(TEST_EXE)" $(CORE_OBJS) $(OBJ_DIR)\test_main.obj $(LIBS)

clean:
	@if exist "$(OUT_DIR)" rmdir /s /q "$(OUT_DIR)"

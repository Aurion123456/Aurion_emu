#pragma once

#include "win.hpp"

#include <cstdint>

namespace probes {

bool hook(const char* name, void* real, void** out);
void prepare_dr_watch();
void start_dr_arming();
void stop_dr_arming();
bool nt_selftest(uint8_t* base);
bool nt_install_check(void* gpa_ptr);
bool install_nt_inline();
size_t populate_nt_ssn_map();
void* nt_wrapper_for_ssn(uint32_t ssn);
uint32_t raw_stub_ssn(const uint8_t* bytes, size_t len);
size_t install_raw_syscall_guard(uint8_t* base);
bool dir_entry_layout_for(uint32_t cls, uint32_t& name_len_off, uint32_t& name_off);
void filter_directory_raw(void* buffer, uint32_t& bytes, uint32_t cls);
void filter_modules(void* info, uint32_t len, uintptr_t hidden);
uintptr_t wrapper_for(const char* symbol);
bool is_self_module_name_a(const char* name);
bool is_self_module_name_w(const wchar_t* name);
uint64_t smooth_timing_step(uint64_t prev_real, uint64_t cur_real, uint64_t prev_virt, uint64_t max_jump,
                            uint64_t clamp_step);

} // namespace probes

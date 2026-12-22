#pragma once

#include <cstddef>
#include <cstdint>

namespace state {

void set_self(void* module);
void* this_module();

void set_base(uint8_t* base);
uint8_t* base();

void set_seed(uint32_t value);
uint32_t seed();

void set_hidden_module(uintptr_t base, size_t size);
void hidden_module(uintptr_t& base, size_t& size);
void add_hidden_region(uintptr_t base, size_t size);
// Resolves a loaded module and hides every page it occupies, whether it was
// mapped from disk or by hand. Returns false when the module is not loaded.
bool register_image(const wchar_t* path_or_region);
bool is_hidden_addr(uintptr_t addr);
bool is_hidden_base(uintptr_t base);
void clear_hidden_regions();
void add_hidden_name(const wchar_t* path_or_name);
bool is_hidden_name_w(const wchar_t* path_or_name);
bool is_hidden_name_a(const char* path_or_name);
void add_hidden_tid(uint32_t tid);
bool is_hidden_tid(uint32_t tid);

void set_id_tramp(uintptr_t base, size_t size);
void id_tramp(uintptr_t& base, size_t& size);

void set_firmware(void* func);
void* firmware();

void set_adapters(void* func);
void* adapters();

void set_t0(int64_t value);
int64_t t0();

void set_t1(int64_t value);
int64_t t1();

void set_hash(void* handle, uint32_t object_len);
void* hash();
uint32_t hash_obj();
void close_hash();

void set_veh(void* handle);
void* veh();

void set_fail(uint32_t code);
uint32_t fail();

void set_dir(const wchar_t* dir, size_t len);
const wchar_t* dir(size_t& len);

} // namespace state

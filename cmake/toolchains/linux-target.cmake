set(CMAKE_SYSTEM_NAME Linux)
set(ERS_TARGET_ARCH "" CACHE STRING "Target architecture (armv7hf or aarch64)")
set(ERS_CROSS_PREFIX "" CACHE STRING "Full target compiler prefix, including the final hyphen")
set(ERS_TARGET_SYSROOT "" CACHE PATH "Target sysroot including OpenSSL and json-c development files")
if(ERS_TARGET_ARCH STREQUAL "armv7hf")
    set(CMAKE_SYSTEM_PROCESSOR armv7l)
    set(target_triple arm-linux-gnueabihf)
elseif(ERS_TARGET_ARCH STREQUAL "aarch64")
    set(CMAKE_SYSTEM_PROCESSOR aarch64)
    set(target_triple aarch64-linux-gnu)
else()
    message(FATAL_ERROR "Set ERS_TARGET_ARCH to armv7hf or aarch64")
endif()
if(NOT IS_DIRECTORY "${ERS_TARGET_SYSROOT}")
    message(FATAL_ERROR "Provide a target sysroot in ERS_TARGET_SYSROOT")
endif()
if(NOT ERS_CROSS_PREFIX)
    set(ERS_CROSS_PREFIX "${target_triple}-")
endif()
set(CMAKE_CXX_COMPILER "${ERS_CROSS_PREFIX}g++")
# 默认不把 sysroot 传给编译器。
#
# 工具链自带的 libc.so 是 GNU ld 脚本，内容写死绝对路径（如 /lib/libc.so.6）。
# 若 sysroot 由 "cp -as" 之类的符号链接农场构成，该脚本实际指向 sysroot 之外，
# ld 会判定脚本不在 sysroot 内，从而不给那些绝对路径加 --sysroot 前缀，
# 直接去读宿主机的 x86-64 libc，报 "file not recognized"。
# 关掉 CMAKE_SYSROOT，仅把 sysroot 当作额外的头文件与库搜索路径即可。
option(ERS_USE_SYSROOT "Pass --sysroot to the cross compiler" OFF)
if(ERS_USE_SYSROOT)
    set(CMAKE_SYSROOT "${ERS_TARGET_SYSROOT}")
endif()
set(CMAKE_FIND_ROOT_PATH "${ERS_TARGET_SYSROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
set(CMAKE_TRY_COMPILE_PLATFORM_VARIABLES ERS_TARGET_ARCH ERS_CROSS_PREFIX ERS_TARGET_SYSROOT)
set(ENV{PKG_CONFIG_SYSROOT_DIR} "${ERS_TARGET_SYSROOT}")
set(CMAKE_CXX_FLAGS_INIT "-isystem ${ERS_TARGET_SYSROOT}/usr/include")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-L${ERS_TARGET_SYSROOT}/usr/lib -L${ERS_TARGET_SYSROOT}/lib")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-L${ERS_TARGET_SYSROOT}/usr/lib -L${ERS_TARGET_SYSROOT}/lib")
set(ENV{PKG_CONFIG_LIBDIR}
    "${ERS_TARGET_SYSROOT}/usr/lib/${target_triple}/pkgconfig:${ERS_TARGET_SYSROOT}/usr/lib/pkgconfig:${ERS_TARGET_SYSROOT}/usr/share/pkgconfig")
set(ENV{PKG_CONFIG_PATH} "")

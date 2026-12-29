include(CheckCCompilerFlag)
include(CheckCXXCompilerFlag)

# Arch Linux's Qt 6 libraries carry GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS
# and reject executables with R_X86_64_COPY relocations against protected Qt
# symbols (e.g. QItemSelectionModel::staticMetaObject).
add_compile_options(-fPIC)
check_c_compiler_flag(-mno-direct-extern-access HAVE_C_NO_DIRECT_EXTERN_ACCESS)
check_cxx_compiler_flag(-mno-direct-extern-access HAVE_CXX_NO_DIRECT_EXTERN_ACCESS)
if (HAVE_C_NO_DIRECT_EXTERN_ACCESS)
    add_compile_options($<$<COMPILE_LANGUAGE:C>:-mno-direct-extern-access>)
endif ()
if (HAVE_CXX_NO_DIRECT_EXTERN_ACCESS)
    add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-mno-direct-extern-access>)
endif ()

find_package(X11 REQUIRED)
if (NOT TARGET X11::xcb)
    message(FATAL_ERROR "libxcb development files were not found")
endif ()

set(PLATFORM_SOURCES src/sys/linux/LinuxCap.cpp include/sys/linux/coreDump.h src/sys/linux/coreDump.cpp src/sys/linux/AutoRun.cpp src/sys/linux/DesktopEntry.cpp src/sys/linux/UrlScheme.cpp src/sys/linux/SystemProxy.cpp include/sys/linux/systemChecks.h src/sys/linux/systemChecks.cpp src/sys/linux/GlobalHotkeysX11.cpp src/sys/linux/GlobalHotkeysKde.cpp)
set(PLATFORM_LIBRARIES dl X11::xcb)

find_path(WAYLAND_CLIENT_INCLUDE_DIR wayland-client.h)
find_library(WAYLAND_CLIENT_LIBRARY wayland-client)
if (WAYLAND_CLIENT_INCLUDE_DIR AND WAYLAND_CLIENT_LIBRARY)
    list(APPEND PLATFORM_SOURCES src/sys/linux/GlobalHotkeysWayland.cpp)
    list(APPEND PLATFORM_LIBRARIES ${WAYLAND_CLIENT_LIBRARY})
    include_directories(${WAYLAND_CLIENT_INCLUDE_DIR})
    nkr_add_compile_definitions(NKR_WAYLAND_HOTKEYS)
else ()
    message(WARNING "libwayland-client development files were not found: global hotkeys will only work on X11 and KDE")
endif ()

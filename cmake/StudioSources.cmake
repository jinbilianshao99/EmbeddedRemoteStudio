# Shared production source inventory. Native CMake consumes these lists directly;
# the standalone Windows build asks this file to export the same relative paths.
cmake_minimum_required(VERSION 3.21)
set(STUDIO_PROTOCOL_SOURCES
    common/protocol.cpp common/mux.cpp common/sample.cpp)

# The normal Agent and isolated loopback tests link the same core. Neither
# lifecycle implementation belongs in the object library.
set(STUDIO_DISPATCH_SOURCES
    agent/dispatch/audit.cpp agent/dispatch/debug.cpp)
set(STUDIO_AGENT_CORE_SOURCES
    agent/main.cpp agent/system_log.cpp agent/redact.cpp agent/lifecycle_signals.cpp
    agent/memory.cpp agent/client_loop.cpp agent/push_stream.cpp
    agent/services.cpp agent/network.cpp agent/network_state.cpp
    agent/directory.cpp agent/download.cpp agent/upload.cpp
    agent/tasks.cpp agent/task_events.cpp agent/editor.cpp agent/checkpoint.cpp
    agent/transport.cpp agent/session.cpp agent/auth_guard.cpp
    agent/config.cpp agent/state_file.cpp agent/txn.cpp
    agent/vendor_backend.cpp agent/network_txn.cpp agent/audit.cpp
    agent/debug.cpp agent/supervisor.cpp agent/program_log.cpp
    agent/file_ops.cpp agent/terminal.cpp agent/discovery.cpp
    agent/extensions.cpp agent/extension/Registry.cpp agent/command_templates.cpp
    agent/stage.cpp agent/children.cpp agent/serial.cpp
    agent/capability.cpp agent/resources.cpp agent/diagnostics.cpp
    agent/coredump.cpp ${STUDIO_DISPATCH_SOURCES})
set(STUDIO_AGENT_LIFECYCLE_SOURCE agent/lifecycle.cpp)

set(STUDIO_HOST_ENTRY_SOURCE host/main.cpp)
set(STUDIO_HOST_SHARED_SOURCES) # For future Host .cpp units shared with the connection test.
set(STUDIO_CONNECTION_SOURCE tests/host_connection.cpp)
set(STUDIO_HOST_SCHEMA host/db/migrations.qrc)
set(STUDIO_VTERM_SOURCES
    third_party/libvterm/src/encoding.c third_party/libvterm/src/keyboard.c
    third_party/libvterm/src/mouse.c third_party/libvterm/src/parser.c
    third_party/libvterm/src/pen.c third_party/libvterm/src/screen.c
    third_party/libvterm/src/state.c third_party/libvterm/src/unicode.c
    third_party/libvterm/src/vterm.c)

# Script mode: write one path per line to a new, private directory only.
# Lists are data, not shell commands. No globbing, eval, downloads or compiler.
if(CMAKE_SCRIPT_MODE_FILE STREQUAL CMAKE_CURRENT_LIST_FILE)
    if(NOT IS_ABSOLUTE "${STUDIO_SOURCE_STAGE}" OR EXISTS "${STUDIO_SOURCE_STAGE}"
       OR IS_SYMLINK "${STUDIO_SOURCE_STAGE}")
        message(FATAL_ERROR "STUDIO_SOURCE_STAGE must name a fresh absolute staging directory")
    endif()
    file(MAKE_DIRECTORY "${STUDIO_SOURCE_STAGE}")
    foreach(_group IN ITEMS PROTOCOL_SOURCES VTERM_SOURCES HOST_ENTRY_SOURCE HOST_SHARED_SOURCES
            CONNECTION_SOURCE HOST_SCHEMA AGENT_CORE_SOURCES AGENT_LIFECYCLE_SOURCE)
        set(_text "")
        foreach(_source IN LISTS STUDIO_${_group})
            if(NOT _source MATCHES "^[A-Za-z0-9_/-]+[.](cpp|c|qrc)$" OR IS_ABSOLUTE "${_source}")
                message(FATAL_ERROR "Unexpected source name in ${_group}: ${_source}")
            endif()
            string(APPEND _text "${_source}\n")
        endforeach()
        file(WRITE "${STUDIO_SOURCE_STAGE}/${_group}" "${_text}")
    endforeach()
endif()

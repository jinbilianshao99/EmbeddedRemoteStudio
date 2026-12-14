# One explicit allowlist for the CMake install tree and the Windows staging
# helper. Do not glob user notes, credentials or temporary fixtures into a build.
cmake_minimum_required(VERSION 3.21)
set(_studio_docs
    CHANGELOG.md
    README.md
    docs/README.md
    docs/build.md
    docs/design.md
    docs/guides/acceptance.md
    docs/guides/build-and-install.md
    docs/guides/module-layout.md
    docs/guides/quickstart.md
    docs/guides/troubleshooting.md
    docs/guides/upgrade.md
    docs/guides/user-guide.md
    docs/network-transactions.md
    docs/phase-0.md
    docs/protocol.md
    docs/review/README.md
    docs/review/baseline.md
    docs/review/cross-abi.md
    docs/review/cross-sdk.sha256
    docs/review/diagnostics.md
    docs/review/files.md
    docs/review/host.md
    docs/review/network.md
    docs/review/platform.md
    docs/review/recovery.md
    docs/review/runtime.md
    docs/review/session.md
    docs/review/target-preflight.md
    docs/review/vendor-inputs.sha256
    docs/verification.md
    examples/loopback/README.md
    examples/loopback/agent.json.in
)

if(CMAKE_SCRIPT_MODE_FILE)
    # package-win.sh creates this private, throwaway application directory.
    if(NOT IS_ABSOLUTE "${STUDIO_DOCS_STAGE}" OR NOT IS_DIRECTORY "${STUDIO_DOCS_STAGE}")
        message(FATAL_ERROR "Pass an absolute, existing STUDIO_DOCS_STAGE directory")
    endif()
    foreach(_dir IN ITEMS docs examples)
        if(EXISTS "${STUDIO_DOCS_STAGE}/${_dir}" OR IS_SYMLINK "${STUDIO_DOCS_STAGE}/${_dir}")
            message(FATAL_ERROR "Refusing to overwrite existing documentation: ${_dir}")
        endif()
    endforeach()
endif()

get_filename_component(_studio_root "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
foreach(_entry IN LISTS _studio_docs)
    get_filename_component(_subdir "${_entry}" DIRECTORY)
    set(_source "${_studio_root}/${_entry}")
    # Source-only SDK builds can configure without documentation, but copying
    # requires all files. Never follow a replacement symlink from a public name.
    if(EXISTS "${_source}")
        file(REAL_PATH "${_source}" _resolved)
        file(REAL_PATH "${_studio_root}" _real_root)
        if(NOT _resolved STREQUAL "${_real_root}/${_entry}")
            message(FATAL_ERROR "Linked documentation is not supported: ${_entry}")
        endif()
    endif()
    if(CMAKE_SCRIPT_MODE_FILE)
        file(MAKE_DIRECTORY "${STUDIO_DOCS_STAGE}/${_subdir}")
        if(EXISTS "${STUDIO_DOCS_STAGE}/${_entry}" OR IS_SYMLINK "${STUDIO_DOCS_STAGE}/${_entry}")
            message(FATAL_ERROR "Private documentation staging directory must be fresh: ${_entry}")
        endif()
        file(COPY_FILE "${_source}" "${STUDIO_DOCS_STAGE}/${_entry}")
    else()
        install(FILES "${_source}" DESTINATION "${CMAKE_INSTALL_DATADIR}/EmbeddedRemoteStudio/${_subdir}")
    endif()
endforeach()
unset(_studio_docs)
unset(_studio_root)
unset(_entry)
unset(_subdir)
unset(_source)
unset(_resolved)
unset(_real_root)

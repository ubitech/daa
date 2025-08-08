ExternalProject_Add(MIRACL_CORE_PROJECT
    GIT_REPOSITORY https://github.com/miracl/core.git
    GIT_TAG master
    PREFIX ${CMAKE_BINARY_DIR}/deps/miracl
    CONFIGURE_COMMAND ""
    BUILD_COMMAND
        ${CMAKE_COMMAND} -E chdir <SOURCE_DIR>/c python3 config64.py test
    BUILD_BYPRODUCTS <SOURCE_DIR>/c/core.a
    UPDATE_DISCONNECTED TRUE
    INSTALL_COMMAND ""
)




set(MIRACL_INCLUDE_PATH ${CMAKE_BINARY_DIR}/deps/miracl/src/MIRACL_CORE_PROJECT/c)
set(MIRACL_LIB_PATH ${CMAKE_BINARY_DIR}/deps/miracl/src/MIRACL_CORE_PROJECT/c)
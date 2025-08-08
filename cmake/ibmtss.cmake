include(ExternalProject)

externalproject_add(IBMTSS
        URL https://github.com/kgoldman/ibmtss/archive/refs/tags/v2.0.1.tar.gz
        URL_MD5 95c1da559df546efb6601d0961ff10a1
        BUILD_IN_SOURCE 0
        PREFIX ${CMAKE_BINARY_DIR}/deps/IBMTSS
        CONFIGURE_COMMAND ""
        BUILD_COMMAND
        cd <SOURCE_DIR> &&
        rm -f CMakeCache.txt &&
        autoreconf -i &&
        ./configure --disable-hwtpm  --disable-tpm-1.2 &&

        make clean &&
        make
        INSTALL_COMMAND ""
        )


set(TSS_INCLUDE_PATH ${CMAKE_BINARY_DIR}/deps/IBMTSS/src/IBMTSS/utils)
set(TSS_LIB_PATH ${CMAKE_BINARY_DIR}/deps/IBMTSS/src/IBMTSS/utils/.libs)


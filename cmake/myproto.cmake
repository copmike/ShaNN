set(SPB_PROTO_USE_CLANG_FORMAT OFF CACHE BOOL "" FORCE)
set(SPB_PROTO_USE_IPO OFF CACHE BOOL "" FORCE)

add_subdirectory(3rdparty/simple-protobuf)

if (TARGET spb-protoc)
    target_compile_options(spb-protoc PRIVATE $<$<NOT:$<CONFIG:Debug>>:-O1 -g0>)
endif ()

spb_protobuf_generate_cpp(PROTO_SRCS PROTO_HDRS core/gen/libcore.proto)

add_custom_target(myproto_hdr DEPENDS ${PROTO_HDRS})

add_library(myproto STATIC ${PROTO_SRCS} ${PROTO_HDRS})
target_compile_options(myproto PRIVATE $<$<NOT:$<CONFIG:Debug>>:-O1 -g0>)
target_link_libraries(myproto
        PUBLIC
        spb-proto
        )

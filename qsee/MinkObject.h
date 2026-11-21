/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstddef>
#include <cstdint>

/** The operation requested from an object: a method id in the low 16 bits. */
typedef uint32_t ObjectOp;

/** The number of arguments of an invoke, by kind, see ObjectCounts_pack(). */
typedef uint32_t ObjectCounts;

typedef void *ObjectCxt;
typedef union ObjectArg ObjectArg;

/** Invokes 'op' on the object with the context 'h'. 0 (Object_OK) or an error. */
typedef int32_t (*ObjectInvoke)(ObjectCxt h, ObjectOp op, ObjectArg *args, ObjectCounts counts);

/** A reference to an object: its invoke function and the context to pass to it. */
struct Object {
    ObjectInvoke invoke;
    ObjectCxt context;
};

/** An output buffer: the callee writes up to 'size' bytes to 'ptr'. */
struct ObjectBuf {
    void *ptr;
    size_t size;
};

/** An input buffer. */
struct ObjectBufIn {
    const void *ptr;
    size_t size;
};

/*
 * One argument of an invoke. The arguments are passed in the order input buffers, output
 * buffers, input objects, output objects.
 */
union ObjectArg {
    ObjectBuf b;
    ObjectBufIn bi;
    Object o;
};

/** Status of a successful invoke. */
inline constexpr int32_t Object_OK = 0;

/** The reference to no object. */
inline constexpr Object Object_NULL = {nullptr, nullptr};

/** Releases the reference. */
inline constexpr ObjectOp Object_OP_release = 0xffff;

/** The counts of an invoke: input buffers, output buffers, input objects, output objects. */
constexpr ObjectCounts ObjectCounts_pack(uint32_t nBuffersIn, uint32_t nBuffersOut,
                                         uint32_t nObjectsIn, uint32_t nObjectsOut) {
    return nBuffersIn | (nBuffersOut << 4) | (nObjectsIn << 8) | (nObjectsOut << 12);
}

/** Invokes 'op' on 'o' with the arguments 'args' (as many as 'k' says). */
inline int32_t Object_invoke(Object o, ObjectOp op, ObjectArg *args, ObjectCounts k) {
    return o.invoke(o.context, op, args, k);
}

/** Whether 'o' is Object_NULL. */
inline bool Object_isNull(Object o) {
    return o.invoke == nullptr;
}

/** Releases the reference in 'loc' (if any) and sets it to Object_NULL. */
inline void Object_ASSIGN_NULL(Object &loc) {
    if (!Object_isNull(loc))
        Object_invoke(loc, Object_OP_release, nullptr, 0);
    loc = Object_NULL;
}

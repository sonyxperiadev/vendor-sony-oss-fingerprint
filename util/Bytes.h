/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

/*
 * Helpers to build and read the byte buffers of the TZ app protocols (all little endian).
 */

#include <cstdint>
#include <cstring>
#include <optional>
#include <ranges>
#include <span>
#include <type_traits>
#include <vector>

namespace util {

/** std::to_underlying of C++23: the number of a scoped enum (wire values, log messages). */
template <typename E>
    requires std::is_enum_v<E>
constexpr std::underlying_type_t<E> Raw(E value) {
    return static_cast<std::underlying_type_t<E>>(value);
}

/** A read-only view of bytes: what the builders and parsers below take. */
using Bytes = std::span<const uint8_t>;

/** A type that can be copied to and from a byte buffer with memcpy(). */
template <typename T>
concept TriviallyCopyable = std::is_trivially_copyable_v<T>;

/**
 * A contiguous range of trivially copyable elements: std::vector, std::array, std::string, C
 * arrays.
 */
template <typename R>
concept ByteSource = std::ranges::contiguous_range<R> && std::ranges::sized_range<R> &&
                     TriviallyCopyable<std::ranges::range_value_t<R>>;

/** The bytes of all elements of 'range', without a copy. */
template <ByteSource R>
Bytes AsBytes(const R &range) {
    return {reinterpret_cast<const uint8_t *>(std::ranges::data(range)),
            std::ranges::size(range) * sizeof(std::ranges::range_value_t<R>)};
}

/** The bytes of one object. */
template <TriviallyCopyable T>
Bytes ObjectBytes(const T &value) {
    return {reinterpret_cast<const uint8_t *>(&value), sizeof(T)};
}

/** A T at 'offset', or nothing if 'data' is too short. */
template <TriviallyCopyable T>
std::optional<T> Read(Bytes data, size_t offset) {
    if (offset > data.size() || data.size() - offset < sizeof(T))
        return std::nullopt;

    T value;
    memcpy(&value, data.data() + offset, sizeof(T));

    return value;
}

/** Read(), or 'fallback' if 'data' is too short. */
template <TriviallyCopyable T>
T ReadOr(Bytes data, size_t offset, T fallback = {}) {
    return Read<T>(data, offset).value_or(fallback);
}

/** Stores a T at 'offset', growing the buffer (with zeros) if needed. */
template <TriviallyCopyable T>
void Write(std::vector<uint8_t> &buffer, size_t offset, const T &value) {
    if (buffer.size() < offset + sizeof(T))
        buffer.resize(offset + sizeof(T), 0);
    memcpy(buffer.data() + offset, &value, sizeof(T));
}

}  // namespace util

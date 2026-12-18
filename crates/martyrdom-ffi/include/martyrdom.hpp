#ifndef MARTYRDOM_HPP
#define MARTYRDOM_HPP

#include "martyrdom.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace martyrdom {

inline uint32_t abi_version() noexcept {
    return martyrdom_abi_version();
}

inline std::string_view version() noexcept {
    const char *v = martyrdom_version();
    return v ? std::string_view(v) : std::string_view{};
}

inline uint64_t capabilities() noexcept {
    return martyrdom_capabilities();
}

inline std::string_view status_name(MartyrdomStatus code) noexcept {
    const char *name = martyrdom_error_code_name(code);
    return name ? std::string_view(name) : std::string_view{"unknown"};
}

/* ============================================================================
 * Error & Exception
 * ============================================================================ */

class Error {
public:
    Error() noexcept = default;
    explicit Error(MartyrdomError *raw) noexcept : ptr_(raw) {}

    Error(const Error &) = delete;
    Error &operator=(const Error &) = delete;

    Error(Error &&other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    Error &operator=(Error &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~Error() noexcept { reset(); }

    void reset(MartyrdomError *raw = nullptr) noexcept {
        if (ptr_) {
            martyrdom_error_free(ptr_);
        }
        ptr_ = raw;
    }

    MartyrdomError *release() noexcept { return std::exchange(ptr_, nullptr); }
    MartyrdomError *raw() const noexcept { return ptr_; }
    MartyrdomError **out_ptr() noexcept {
        reset();
        return &ptr_;
    }

    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    MartyrdomStatus code() const noexcept { return martyrdom_error_code(ptr_); }

    std::string_view code_name() const noexcept { return status_name(code()); }

    std::string_view message() const noexcept {
        const char *msg = martyrdom_error_message(ptr_);
        return msg ? std::string_view(msg) : std::string_view{};
    }

private:
    MartyrdomError *ptr_ = nullptr;
};

class Exception : public std::runtime_error {
public:
    Exception(MartyrdomStatus status, const std::string &message)
        : std::runtime_error(message), status_(status) {}

    explicit Exception(MartyrdomStatus status, Error &&err)
        : std::runtime_error(
              err ? std::string(err.message()) : std::string(martyrdom::status_name(status))),
          status_(err ? err.code() : status) {
        err.reset();
    }

    MartyrdomStatus status() const noexcept { return status_; }
    std::string_view status_name() const noexcept { return martyrdom::status_name(status_); }

private:
    MartyrdomStatus status_;
};

namespace detail {

inline void throw_if_error(MartyrdomStatus status, Error &&err) {
    if (status != MARTYRDOM_STATUS_OK) {
        throw Exception(status, std::move(err));
    }
}

inline const char *opt_cstr(const std::optional<std::string> &value) noexcept {
    return value.has_value() ? value->c_str() : nullptr;
}

} // namespace detail

/* ============================================================================
 * Buffers & Value Slices
 * ============================================================================ */

class Buffer {
public:
    Buffer() noexcept = default;
    explicit Buffer(MartyrdomBuffer raw) noexcept : raw_(raw) {}

    Buffer(const Buffer &) = delete;
    Buffer &operator=(const Buffer &) = delete;

    Buffer(Buffer &&other) noexcept : raw_(std::exchange(other.raw_, MartyrdomBuffer{nullptr, 0, 0})) {}
    Buffer &operator=(Buffer &&other) noexcept {
        if (this != &other) {
            reset();
            raw_ = std::exchange(other.raw_, MartyrdomBuffer{nullptr, 0, 0});
        }
        return *this;
    }

    ~Buffer() noexcept { reset(); }

    void reset() noexcept {
        if (raw_.data != nullptr || raw_.capacity != 0) {
            martyrdom_buffer_free(raw_);
            raw_ = MartyrdomBuffer{nullptr, 0, 0};
        }
    }

    MartyrdomBuffer *out_ptr() noexcept {
        reset();
        return &raw_;
    }

    const uint8_t *data() const noexcept { return raw_.data; }
    size_t size() const noexcept { return raw_.len; }
    bool empty() const noexcept { return raw_.len == 0; }

    std::string_view as_string_view() const noexcept {
        return raw_.data ? std::string_view(reinterpret_cast<const char *>(raw_.data), raw_.len)
                         : std::string_view{};
    }

    std::string to_string() const { return std::string(as_string_view()); }

    std::vector<uint8_t> to_bytes() const {
        if (!raw_.data || raw_.len == 0) {
            return {};
        }
        return std::vector<uint8_t>(raw_.data, raw_.data + raw_.len);
    }

private:
    MartyrdomBuffer raw_{nullptr, 0, 0};
};

class SecretBuffer {
public:
    SecretBuffer() noexcept = default;
    explicit SecretBuffer(MartyrdomSecretBuffer raw) noexcept : raw_(raw) {}

    SecretBuffer(const SecretBuffer &) = delete;
    SecretBuffer &operator=(const SecretBuffer &) = delete;

    SecretBuffer(SecretBuffer &&other) noexcept
        : raw_(std::exchange(other.raw_, MartyrdomSecretBuffer{nullptr, 0, 0})) {}
    SecretBuffer &operator=(SecretBuffer &&other) noexcept {
        if (this != &other) {
            reset();
            raw_ = std::exchange(other.raw_, MartyrdomSecretBuffer{nullptr, 0, 0});
        }
        return *this;
    }

    ~SecretBuffer() noexcept { reset(); }

    void reset() noexcept {
        if (raw_.data != nullptr || raw_.capacity != 0) {
            martyrdom_secret_buffer_free(raw_);
            raw_ = MartyrdomSecretBuffer{nullptr, 0, 0};
        }
    }

    MartyrdomSecretBuffer *out_ptr() noexcept {
        reset();
        return &raw_;
    }

    const uint8_t *data() const noexcept { return raw_.data; }
    size_t size() const noexcept { return raw_.len; }
    bool empty() const noexcept { return raw_.len == 0; }

    std::string_view as_string_view() const noexcept {
        return raw_.data ? std::string_view(reinterpret_cast<const char *>(raw_.data), raw_.len)
                         : std::string_view{};
    }

private:
    MartyrdomSecretBuffer raw_{nullptr, 0, 0};
};

class ContentSlice {
public:
    ContentSlice() noexcept = default;
    explicit ContentSlice(MartyrdomContentSlice raw) noexcept : raw_(raw) {}

    ContentSlice(const ContentSlice &) = delete;
    ContentSlice &operator=(const ContentSlice &) = delete;

    ContentSlice(ContentSlice &&other) noexcept
        : raw_(std::exchange(other.raw_, empty_raw())) {}
    ContentSlice &operator=(ContentSlice &&other) noexcept {
        if (this != &other) {
            reset();
            raw_ = std::exchange(other.raw_, empty_raw());
        }
        return *this;
    }

    ~ContentSlice() noexcept { reset(); }

    void reset() noexcept {
        martyrdom_content_slice_free(raw_);
        raw_ = empty_raw();
    }

    MartyrdomContentSlice *out_ptr() noexcept {
        reset();
        return &raw_;
    }

    const uint8_t *bytes_data() const noexcept { return raw_.bytes.data; }
    size_t bytes_size() const noexcept { return raw_.bytes.len; }

    std::string_view bytes_view() const noexcept {
        return raw_.bytes.data
                   ? std::string_view(reinterpret_cast<const char *>(raw_.bytes.data), raw_.bytes.len)
                   : std::string_view{};
    }

    std::string_view mime_type() const noexcept {
        return raw_.mime_type.data
                   ? std::string_view(reinterpret_cast<const char *>(raw_.mime_type.data),
                                      raw_.mime_type.len)
                   : std::string_view{};
    }

    uint64_t offset() const noexcept { return raw_.offset; }
    uint64_t total() const noexcept { return raw_.total; }
    bool partial() const noexcept { return raw_.partial; }

private:
    static constexpr MartyrdomContentSlice empty_raw() noexcept {
        return MartyrdomContentSlice{
            MartyrdomBuffer{nullptr, 0, 0},
            MartyrdomBuffer{nullptr, 0, 0},
            0,
            0,
            false,
        };
    }

    MartyrdomContentSlice raw_ = empty_raw();
};

class SafePreview {
public:
    SafePreview() noexcept = default;
    explicit SafePreview(MartyrdomSafePreview raw) noexcept : raw_(raw) {}

    SafePreview(const SafePreview &) = delete;
    SafePreview &operator=(const SafePreview &) = delete;

    SafePreview(SafePreview &&other) noexcept : raw_(std::exchange(other.raw_, empty_raw())) {}
    SafePreview &operator=(SafePreview &&other) noexcept {
        if (this != &other) {
            reset();
            raw_ = std::exchange(other.raw_, empty_raw());
        }
        return *this;
    }

    ~SafePreview() noexcept { reset(); }

    void reset() noexcept {
        martyrdom_safe_preview_free(raw_);
        raw_ = empty_raw();
    }

    MartyrdomSafePreview *out_ptr() noexcept {
        reset();
        return &raw_;
    }

    MartyrdomSafePreviewKind kind() const noexcept { return raw_.kind; }
    uint32_t width() const noexcept { return raw_.width; }
    uint32_t height() const noexcept { return raw_.height; }
    const uint8_t *data() const noexcept { return raw_.data.data; }
    size_t size() const noexcept { return raw_.data.len; }

    std::string_view as_string_view() const noexcept {
        return raw_.data.data
                   ? std::string_view(reinterpret_cast<const char *>(raw_.data.data), raw_.data.len)
                   : std::string_view{};
    }

private:
    static constexpr MartyrdomSafePreview empty_raw() noexcept {
        return MartyrdomSafePreview{
            MARTYRDOM_PREVIEW_IMAGE_RGBA,
            0,
            0,
            MartyrdomBuffer{nullptr, 0, 0},
        };
    }

    MartyrdomSafePreview raw_ = empty_raw();
};

/* ============================================================================
 * Cancellation Token & Secret Bag
 * ============================================================================ */

class CancelToken {
public:
    CancelToken() : ptr_(martyrdom_cancel_token_new()) {
        if (!ptr_) {
            throw Exception(MARTYRDOM_STATUS_INTERNAL, "failed to allocate CancelToken");
        }
    }

    CancelToken(const CancelToken &) = delete;
    CancelToken &operator=(const CancelToken &) = delete;

    CancelToken(CancelToken &&other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    CancelToken &operator=(CancelToken &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~CancelToken() noexcept { reset(); }

    void reset() noexcept {
        if (ptr_) {
            martyrdom_cancel_token_free(ptr_);
            ptr_ = nullptr;
        }
    }

    void cancel() const noexcept { martyrdom_cancel_token_cancel(ptr_); }
    bool is_canceled() const noexcept { return martyrdom_cancel_token_is_canceled(ptr_); }
    const MartyrdomCancelToken *raw() const noexcept { return ptr_; }

private:
    MartyrdomCancelToken *ptr_ = nullptr;
};

class SecretBag {
public:
    SecretBag() : ptr_(martyrdom_secret_bag_new()) {
        if (!ptr_) {
            throw Exception(MARTYRDOM_STATUS_INTERNAL, "failed to allocate SecretBag");
        }
    }

    SecretBag(const SecretBag &) = delete;
    SecretBag &operator=(const SecretBag &) = delete;

    SecretBag(SecretBag &&other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    SecretBag &operator=(SecretBag &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~SecretBag() noexcept { reset(); }

    void reset() noexcept {
        if (ptr_) {
            martyrdom_secret_bag_free(ptr_);
            ptr_ = nullptr;
        }
    }

    void clear() noexcept { martyrdom_secret_bag_clear(ptr_); }

    void set_bitlocker_unlock(const std::string &volume_object_id, std::string_view recovery_password) {
        Error err;
        detail::throw_if_error(
            martyrdom_secret_bag_set_bitlocker_unlock(
                ptr_,
                volume_object_id.c_str(),
                reinterpret_cast<const uint8_t *>(recovery_password.data()),
                recovery_password.size(),
                err.out_ptr()),
            std::move(err));
    }

    void add_analysis_secret(
        const std::string &technique_id,
        const std::string &slot,
        MartyrdomSecretKind kind,
        std::string_view value) {
        Error err;
        detail::throw_if_error(
            martyrdom_secret_bag_add_analysis_secret(
                ptr_,
                technique_id.c_str(),
                slot.c_str(),
                kind,
                reinterpret_cast<const uint8_t *>(value.data()),
                value.size(),
                err.out_ptr()),
            std::move(err));
    }

    void set_firefox_primary_password(std::string_view value) {
        Error err;
        detail::throw_if_error(
            martyrdom_secret_bag_set_firefox_primary_password(
                ptr_, reinterpret_cast<const uint8_t *>(value.data()), value.size(), err.out_ptr()),
            std::move(err));
    }

    void set_chromium_safe_storage_password(std::string_view value) {
        Error err;
        detail::throw_if_error(
            martyrdom_secret_bag_set_chromium_safe_storage_password(
                ptr_, reinterpret_cast<const uint8_t *>(value.data()), value.size(), err.out_ptr()),
            std::move(err));
    }

    void set_chromium_master_key_hex(std::string_view value) {
        Error err;
        detail::throw_if_error(
            martyrdom_secret_bag_set_chromium_master_key_hex(
                ptr_, reinterpret_cast<const uint8_t *>(value.data()), value.size(), err.out_ptr()),
            std::move(err));
    }

    void set_electron_safe_storage_password(std::string_view value) {
        Error err;
        detail::throw_if_error(
            martyrdom_secret_bag_set_electron_safe_storage_password(
                ptr_, reinterpret_cast<const uint8_t *>(value.data()), value.size(), err.out_ptr()),
            std::move(err));
    }

    void set_electron_master_key_hex(std::string_view value) {
        Error err;
        detail::throw_if_error(
            martyrdom_secret_bag_set_electron_master_key_hex(
                ptr_, reinterpret_cast<const uint8_t *>(value.data()), value.size(), err.out_ptr()),
            std::move(err));
    }

    MartyrdomSecretBag *raw() noexcept { return ptr_; }
    const MartyrdomSecretBag *raw() const noexcept { return ptr_; }

private:
    MartyrdomSecretBag *ptr_ = nullptr;
};

/* ============================================================================
 * Live Event Subscription & Pull-Based Event Stream
 * ============================================================================ */

class Subscription {
public:
    using Callback = std::function<void(std::string_view)>;

    Subscription() noexcept = default;
    Subscription(MartyrdomSubscription *raw, std::unique_ptr<Callback> callback) noexcept
        : ptr_(raw), callback_(std::move(callback)) {}

    Subscription(const Subscription &) = delete;
    Subscription &operator=(const Subscription &) = delete;

    Subscription(Subscription &&other) noexcept
        : ptr_(std::exchange(other.ptr_, nullptr)), callback_(std::move(other.callback_)) {}
    Subscription &operator=(Subscription &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
            callback_ = std::move(other.callback_);
        }
        return *this;
    }

    ~Subscription() noexcept { reset(); }

    void reset() noexcept {
        // Unsubscribe and join the background forwarder BEFORE freeing callback_.
        if (ptr_) {
            martyrdom_subscription_free(ptr_);
            ptr_ = nullptr;
        }
        callback_.reset();
    }

    explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    MartyrdomSubscription *ptr_ = nullptr;
    std::unique_ptr<Callback> callback_;
};

struct EventPollResult {
    bool has_event = false;
    bool closed = false;
    Buffer json;
};

class EventStream {
public:
    EventStream() noexcept = default;
    explicit EventStream(MartyrdomEventStream *raw) noexcept : ptr_(raw) {}

    EventStream(const EventStream &) = delete;
    EventStream &operator=(const EventStream &) = delete;

    EventStream(EventStream &&other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    EventStream &operator=(EventStream &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~EventStream() noexcept { reset(); }

    void reset() noexcept {
        if (ptr_) {
            martyrdom_event_stream_free(ptr_);
            ptr_ = nullptr;
        }
    }

    EventPollResult next(uint64_t timeout_ms = 0) const {
        EventPollResult out;
        Error err;
        detail::throw_if_error(
            martyrdom_event_stream_next(
                ptr_, timeout_ms, &out.has_event, &out.closed, out.json.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    uint64_t dropped() const noexcept { return martyrdom_event_stream_dropped(ptr_); }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }
    const MartyrdomEventStream *raw() const noexcept { return ptr_; }

private:
    MartyrdomEventStream *ptr_ = nullptr;
};

/* ============================================================================
 * Investigation Snapshot
 * ============================================================================ */

class InvestigationSnapshot {
public:
    InvestigationSnapshot() noexcept = default;
    explicit InvestigationSnapshot(MartyrdomInvestigationSnapshot *raw) noexcept : ptr_(raw) {}

    InvestigationSnapshot(const InvestigationSnapshot &) = delete;
    InvestigationSnapshot &operator=(const InvestigationSnapshot &) = delete;

    InvestigationSnapshot(InvestigationSnapshot &&other) noexcept
        : ptr_(std::exchange(other.ptr_, nullptr)) {}
    InvestigationSnapshot &operator=(InvestigationSnapshot &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~InvestigationSnapshot() noexcept { reset(); }

    void reset() noexcept {
        if (ptr_) {
            martyrdom_investigation_snapshot_free(ptr_);
            ptr_ = nullptr;
        }
    }

    explicit operator bool() const noexcept { return ptr_ != nullptr; }
    const MartyrdomInvestigationSnapshot *raw() const noexcept { return ptr_; }

    Buffer summary() const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_snapshot_summary(ptr_, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer get_item(const std::string &source_id, const std::string &item_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_snapshot_get_item(
                ptr_, source_id.c_str(), item_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer page_items(size_t offset, size_t limit = 0) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_snapshot_page_items(
                ptr_, offset, limit, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer query(const std::string &q, size_t limit = 0) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_query(ptr_, q.c_str(), limit, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer timeline(const std::optional<std::string> &request_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_timeline(
                ptr_, detail::opt_cstr(request_json), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer conversations(const std::optional<std::string> &request_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_conversations(
                ptr_, detail::opt_cstr(request_json), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer graph_anchors(
        const std::optional<std::string> &q = std::nullopt,
        size_t limit = 0) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_graph_anchors(
                ptr_, detail::opt_cstr(q), limit, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer graph_neighbors(const std::string &request_json) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_graph_neighbors(
                ptr_, request_json.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer similarity_references(
        const std::string &metric,
        const std::optional<std::string> &filter = std::nullopt,
        size_t limit = 0) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_similarity_references(
                ptr_, metric.c_str(), detail::opt_cstr(filter), limit, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer similarity_find(const std::string &request_json) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_similarity_find(
                ptr_, request_json.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer history(const std::optional<std::string> &request_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_history(
                ptr_, detail::opt_cstr(request_json), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

private:
    MartyrdomInvestigationSnapshot *ptr_ = nullptr;
};

/* ============================================================================
 * Stateless Helper Functions
 * ============================================================================ */

inline Buffer browse_filesystem(
    const std::optional<std::string> &path = std::nullopt,
    const std::optional<std::string> &mode = std::nullopt) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_browse_filesystem(
            detail::opt_cstr(path), detail::opt_cstr(mode), out.out_ptr(), err.out_ptr()),
        std::move(err));
    return out;
}

inline Buffer memory_symbol_root() {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_memory_symbol_root(out.out_ptr(), err.out_ptr()), std::move(err));
    return out;
}

inline Buffer classify_file(const std::string &mime_type, const std::string &file_name) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_classify_file(mime_type.c_str(), file_name.c_str(), out.out_ptr(), err.out_ptr()),
        std::move(err));
    return out;
}

inline Buffer preflight_image(const std::string &kind, const uint8_t *bytes, size_t len) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_preflight_image(kind.c_str(), bytes, len, out.out_ptr(), err.out_ptr()),
        std::move(err));
    return out;
}

inline Buffer parse_safe_html(std::string_view html) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_parse_safe_html(
            reinterpret_cast<const uint8_t *>(html.data()), html.size(), out.out_ptr(), err.out_ptr()),
        std::move(err));
    return out;
}

inline Buffer parse_i30(const uint8_t *bytes, size_t len) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_parse_i30(bytes, len, out.out_ptr(), err.out_ptr()), std::move(err));
    return out;
}

inline Buffer parse_sqlite_preview(const uint8_t *bytes, size_t len) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_parse_sqlite_preview(bytes, len, out.out_ptr(), err.out_ptr()), std::move(err));
    return out;
}

inline Buffer parse_finder_preview(const std::string &file_name, const uint8_t *bytes, size_t len) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_parse_finder_preview(file_name.c_str(), bytes, len, out.out_ptr(), err.out_ptr()),
        std::move(err));
    return out;
}

inline Buffer lab_list_readers() {
    Buffer out;
    Error err;
    detail::throw_if_error(martyrdom_lab_list_readers(out.out_ptr(), err.out_ptr()), std::move(err));
    return out;
}

inline Buffer gallery_cluster(
    const std::string &items_json,
    const std::optional<std::string> &filter_json = std::nullopt) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_gallery_cluster(
            items_json.c_str(), detail::opt_cstr(filter_json), out.out_ptr(), err.out_ptr()),
        std::move(err));
    return out;
}

inline Buffer firmware_scan(const std::string &image_path) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_firmware_scan(image_path.c_str(), out.out_ptr(), err.out_ptr()), std::move(err));
    return out;
}

inline Buffer firmware_import(
    const std::string &image_path,
    const std::string &destination_dir,
    const std::optional<std::string> &options_json = std::nullopt) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_firmware_import(
            image_path.c_str(),
            destination_dir.c_str(),
            detail::opt_cstr(options_json),
            out.out_ptr(),
            err.out_ptr()),
        std::move(err));
    return out;
}

inline Buffer firmware_inspect_tree(const std::string &root_dir) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_firmware_inspect_tree(root_dir.c_str(), out.out_ptr(), err.out_ptr()),
        std::move(err));
    return out;
}

inline Buffer firmware_merge_overlay(
    const std::string &lower_dir,
    const std::string &upper_dir,
    const std::string &output_dir,
    bool compare = false) {
    Buffer out;
    Error err;
    detail::throw_if_error(
        martyrdom_firmware_merge_overlay(
            lower_dir.c_str(),
            upper_dir.c_str(),
            output_dir.c_str(),
            compare,
            out.out_ptr(),
            err.out_ptr()),
        std::move(err));
    return out;
}

/* ============================================================================
 * Coordinator Handle (Core)
 * ============================================================================ */

class Core {
public:
    Core() noexcept = default;
    explicit Core(MartyrdomCore *raw) noexcept : ptr_(raw) {}

    Core(const Core &) = delete;
    Core &operator=(const Core &) = delete;

    Core(Core &&other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    Core &operator=(Core &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~Core() noexcept { reset(); }

    void reset() noexcept {
        if (ptr_) {
            martyrdom_core_free(ptr_);
            ptr_ = nullptr;
        }
    }

    explicit operator bool() const noexcept { return ptr_ != nullptr; }
    const MartyrdomCore *raw() const noexcept { return ptr_; }

    static Core open(const std::optional<std::string> &config_json = std::nullopt) {
        MartyrdomCore *raw = nullptr;
        Error err;
        detail::throw_if_error(
            martyrdom_core_open(detail::opt_cstr(config_json), &raw, err.out_ptr()),
            std::move(err));
        return Core(raw);
    }

    static Core open_env() {
        MartyrdomCore *raw = nullptr;
        Error err;
        detail::throw_if_error(martyrdom_core_open_env(&raw, err.out_ptr()), std::move(err));
        return Core(raw);
    }

    /* Health, Diagnostics, Catalog & Cases */

    Buffer health() const {
        Buffer out;
        Error err;
        detail::throw_if_error(martyrdom_health(ptr_, out.out_ptr(), err.out_ptr()), std::move(err));
        return out;
    }

    Buffer runtime_diagnostics() const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_runtime_diagnostics(ptr_, out.out_ptr(), err.out_ptr()), std::move(err));
        return out;
    }

    Buffer deletion_capabilities() const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_deletion_capabilities(ptr_, out.out_ptr(), err.out_ptr()), std::move(err));
        return out;
    }

    Buffer list_techniques() const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_list_techniques(ptr_, out.out_ptr(), err.out_ptr()), std::move(err));
        return out;
    }

    Buffer list_cases() const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_list_cases(ptr_, out.out_ptr(), err.out_ptr()), std::move(err));
        return out;
    }

    Buffer get_case(const std::string &case_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_get_case(ptr_, case_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer create_case(const std::string &request_json) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_create_case(ptr_, request_json.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer update_case(const std::string &case_id, const std::string &request_json) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_update_case(
                ptr_, case_id.c_str(), request_json.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    void delete_case(const std::string &case_id) const {
        Error err;
        detail::throw_if_error(
            martyrdom_delete_case(ptr_, case_id.c_str(), err.out_ptr()), std::move(err));
    }

    Buffer export_case(const std::string &case_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_export_case(ptr_, case_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer import_case(const uint8_t *bytes, size_t len) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_import_case(ptr_, bytes, len, out.out_ptr(), err.out_ptr()), std::move(err));
        return out;
    }

    Buffer export_destination(const std::string &path) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_export_destination(ptr_, path.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer list_audit_events(const std::string &case_id, size_t limit = 100) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_list_audit_events(ptr_, case_id.c_str(), limit, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    /* Data Sources */

    Buffer probe_bitlocker_source(const std::string &path) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_probe_bitlocker_source(ptr_, path.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer list_sources(const std::string &case_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_list_sources(ptr_, case_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer get_source(const std::string &case_id, const std::string &source_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_get_source(
                ptr_, case_id.c_str(), source_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer create_source(
        const std::string &case_id,
        const std::string &request_json,
        SecretBag *secrets = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_create_source(
                ptr_,
                case_id.c_str(),
                request_json.c_str(),
                secrets ? secrets->raw() : nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer create_memory_source(
        const std::string &case_id,
        const std::string &request_json,
        const std::string &memory_config_json) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_create_memory_source(
                ptr_,
                case_id.c_str(),
                request_json.c_str(),
                memory_config_json.c_str(),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer verified_memory_path(const std::string &case_id, const std::string &source_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_verified_memory_path(
                ptr_, case_id.c_str(), source_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer memory_platform(const std::string &case_id, const std::string &source_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_memory_platform(
                ptr_, case_id.c_str(), source_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    void delete_source(const std::string &case_id, const std::string &source_id) const {
        Error err;
        detail::throw_if_error(
            martyrdom_delete_source(ptr_, case_id.c_str(), source_id.c_str(), err.out_ptr()),
            std::move(err));
    }

    Buffer source_summary(
        const std::string &case_id,
        const std::string &source_id,
        uint16_t facet_limit = 20) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_source_summary(
                ptr_, case_id.c_str(), source_id.c_str(), facet_limit, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer source_file_roots(
        const std::string &case_id,
        const std::string &source_id,
        const std::optional<std::string> &query_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_source_file_roots(
                ptr_,
                case_id.c_str(),
                source_id.c_str(),
                detail::opt_cstr(query_json),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    /* Analysis & Technique Planning */

    Buffer start_analysis(
        const std::string &case_id,
        const std::string &source_id,
        const std::string &request_json,
        SecretBag *secrets = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_start_analysis(
                ptr_,
                case_id.c_str(),
                source_id.c_str(),
                request_json.c_str(),
                secrets ? secrets->raw() : nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer list_jobs(const std::string &case_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_list_jobs(ptr_, case_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer technique_coverage(const std::string &case_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_technique_coverage(ptr_, case_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer analysis_progress(
        const std::string &case_id,
        const std::optional<std::string> &source_id = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_analysis_progress(
                ptr_, case_id.c_str(), detail::opt_cstr(source_id), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer plan_technique_selection(
        const std::string &source_kind,
        const std::optional<std::string> &request_json = std::nullopt,
        const std::optional<std::string> &case_id = std::nullopt,
        const std::optional<std::string> &source_id = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_plan_technique_selection(
                ptr_,
                detail::opt_cstr(case_id),
                detail::opt_cstr(source_id),
                source_kind.c_str(),
                detail::opt_cstr(request_json),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    /* Files, Content & Artifacts */

    Buffer list_files(
        const std::string &case_id,
        const std::optional<std::string> &query_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_list_files(
                ptr_, case_id.c_str(), detail::opt_cstr(query_json), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer get_file(const std::string &case_id, const std::string &file_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_get_file(ptr_, case_id.c_str(), file_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    ContentSlice read_file_range(
        const std::string &case_id,
        const std::string &file_id,
        uint64_t offset,
        uint64_t length) const {
        ContentSlice slice;
        Error err;
        detail::throw_if_error(
            martyrdom_read_file_range(
                ptr_, case_id.c_str(), file_id.c_str(), offset, length, slice.out_ptr(), err.out_ptr()),
            std::move(err));
        return slice;
    }

    Buffer read_strings_page(
        const std::string &case_id,
        const std::string &file_id,
        const std::optional<std::string> &query_json = std::nullopt,
        const std::optional<std::string> &cursor = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_read_strings_page(
                ptr_,
                case_id.c_str(),
                file_id.c_str(),
                detail::opt_cstr(query_json),
                detail::opt_cstr(cursor),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer list_artifacts(
        const std::string &case_id,
        const std::optional<std::string> &query_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_list_artifacts(
                ptr_, case_id.c_str(), detail::opt_cstr(query_json), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer get_artifact(const std::string &case_id, const std::string &artifact_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_get_artifact(
                ptr_, case_id.c_str(), artifact_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    SecretBuffer reveal_artifact_secret(
        const std::string &case_id,
        const std::string &source_id,
        const std::string &artifact_id,
        const std::string &field_path) const {
        SecretBuffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_reveal_artifact_secret(
                ptr_,
                case_id.c_str(),
                source_id.c_str(),
                artifact_id.c_str(),
                field_path.c_str(),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer artifact_facets(
        const std::string &case_id,
        const std::optional<std::string> &source_id = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_artifact_facets(
                ptr_, case_id.c_str(), detail::opt_cstr(source_id), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer artifact_taxonomy(
        const std::string &case_id,
        const std::optional<std::string> &source_id = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_artifact_taxonomy(
                ptr_, case_id.c_str(), detail::opt_cstr(source_id), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    /* Events */

    Buffer list_events_after(
        const std::string &case_id,
        uint64_t after_sequence,
        size_t limit = 100) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_list_events_after(
                ptr_, case_id.c_str(), after_sequence, limit, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer recent_events(const std::string &case_id, size_t limit = 100) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_recent_events(ptr_, case_id.c_str(), limit, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Subscription subscribe_events(
        Subscription::Callback callback,
        const std::optional<std::string> &case_id = std::nullopt) const {
        auto cb_holder = std::make_unique<Subscription::Callback>(std::move(callback));
        MartyrdomSubscription *raw = nullptr;
        Error err;
        auto trampoline = [](const uint8_t *json, size_t len, void *user_data) {
            auto *fn = static_cast<Subscription::Callback *>(user_data);
            if (fn && *fn && json) {
                (*fn)(std::string_view(reinterpret_cast<const char *>(json), len));
            }
        };
        detail::throw_if_error(
            martyrdom_subscribe_events(
                ptr_, detail::opt_cstr(case_id), trampoline, cb_holder.get(), &raw, err.out_ptr()),
            std::move(err));
        return Subscription(raw, std::move(cb_holder));
    }

    EventStream open_event_stream(
        const std::optional<std::string> &case_id = std::nullopt,
        size_t capacity = 0) const {
        MartyrdomEventStream *raw = nullptr;
        Error err;
        detail::throw_if_error(
            martyrdom_event_stream_open(
                ptr_, detail::opt_cstr(case_id), capacity, &raw, err.out_ptr()),
            std::move(err));
        return EventStream(raw);
    }

    /* Workbench: Extraction, Search, Previews, Lab */

    Buffer extract_file(
        const std::string &case_id,
        const std::string &file_id,
        const std::string &destination_path,
        uint64_t max_content_bytes = 0,
        const CancelToken *cancel = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_extract_file(
                ptr_,
                case_id.c_str(),
                file_id.c_str(),
                destination_path.c_str(),
                max_content_bytes,
                cancel ? cancel->raw() : nullptr,
                nullptr,
                nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer hex_search_file(
        const std::string &case_id,
        const std::string &file_id,
        const std::string &request_json,
        const CancelToken *cancel = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_hex_search_file(
                ptr_,
                case_id.c_str(),
                file_id.c_str(),
                request_json.c_str(),
                cancel ? cancel->raw() : nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    SafePreview decode_safe_preview(
        const std::string &case_id,
        const std::string &file_id,
        uint64_t max_bytes = 0) const {
        SafePreview preview;
        Error err;
        detail::throw_if_error(
            martyrdom_decode_safe_preview(
                ptr_, case_id.c_str(), file_id.c_str(), max_bytes, preview.out_ptr(), err.out_ptr()),
            std::move(err));
        return preview;
    }

    Buffer structured_preview(
        const std::string &case_id,
        const std::string &file_id,
        uint64_t max_bytes = 0) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_structured_preview(
                ptr_, case_id.c_str(), file_id.c_str(), max_bytes, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer lab_run_action(
        const std::string &case_id,
        const std::string &file_id,
        const std::string &action_json,
        Buffer *out_sheet_rgb = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_lab_run_action(
                ptr_,
                case_id.c_str(),
                file_id.c_str(),
                action_json.c_str(),
                out.out_ptr(),
                out_sheet_rgb ? out_sheet_rgb->out_ptr() : nullptr,
                err.out_ptr()),
            std::move(err));
        return out;
    }

    /* Workbench: Investigation Workspaces, Snapshots, Notebook & Reports */

    Buffer file_biography(
        const std::string &case_id,
        const std::string &file_id,
        const CancelToken *cancel = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_file_biography(
                ptr_,
                case_id.c_str(),
                file_id.c_str(),
                cancel ? cancel->raw() : nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer compare_snapshots(
        const std::string &case_id,
        const std::string &source_a_id,
        const std::string &source_b_id,
        const CancelToken *cancel = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_compare_snapshots(
                ptr_,
                case_id.c_str(),
                source_a_id.c_str(),
                source_b_id.c_str(),
                cancel ? cancel->raw() : nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer activity_sessions(
        const std::string &case_id,
        const std::optional<std::string> &source_id = std::nullopt,
        int64_t gap_minutes = 0,
        const CancelToken *cancel = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_activity_sessions(
                ptr_,
                case_id.c_str(),
                detail::opt_cstr(source_id),
                gap_minutes,
                cancel ? cancel->raw() : nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer evidence_links(
        const std::string &case_id,
        const std::string &mode,
        const std::optional<std::string> &source_id = std::nullopt,
        const CancelToken *cancel = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_evidence_links(
                ptr_,
                case_id.c_str(),
                detail::opt_cstr(source_id),
                mode.c_str(),
                cancel ? cancel->raw() : nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer geolocation_extract(
        const std::string &case_id,
        const std::optional<std::string> &query_json = std::nullopt,
        const CancelToken *cancel = nullptr) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_geolocation_extract(
                ptr_,
                case_id.c_str(),
                detail::opt_cstr(query_json),
                cancel ? cancel->raw() : nullptr,
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    InvestigationSnapshot load_investigation_snapshot(
        const std::string &case_id,
        const CancelToken *cancel = nullptr) const {
        MartyrdomInvestigationSnapshot *raw = nullptr;
        Error err;
        detail::throw_if_error(
            martyrdom_investigation_snapshot_load(
                ptr_, case_id.c_str(), cancel ? cancel->raw() : nullptr, &raw, err.out_ptr()),
            std::move(err));
        return InvestigationSnapshot(raw);
    }

    Buffer notebook_load(const std::string &case_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_notebook_load(ptr_, case_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer notebook_upsert(const std::string &case_id, const std::string &entry_json) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_notebook_upsert(
                ptr_, case_id.c_str(), entry_json.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer notebook_remove(
        const std::string &case_id,
        const std::string &source_id,
        const std::string &kind,
        const std::string &entry_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_notebook_remove(
                ptr_,
                case_id.c_str(),
                source_id.c_str(),
                kind.c_str(),
                entry_id.c_str(),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer report_render_html(
        const std::string &case_id,
        const std::optional<std::string> &options_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_report_render_html(
                ptr_, case_id.c_str(), detail::opt_cstr(options_json), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer report_write_html(
        const std::string &case_id,
        const std::string &destination_path,
        const std::optional<std::string> &options_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_report_write_html(
                ptr_,
                case_id.c_str(),
                destination_path.c_str(),
                detail::opt_cstr(options_json),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    /* Workbench: Memory */

    Buffer memory_coverage(const std::string &case_id, const std::string &source_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_memory_coverage(
                ptr_, case_id.c_str(), source_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    size_t memory_export_timeline_csv(
        const std::string &case_id,
        const std::string &source_id,
        const std::string &destination_path) const {
        size_t written = 0;
        Error err;
        detail::throw_if_error(
            martyrdom_memory_export_timeline_csv(
                ptr_,
                case_id.c_str(),
                source_id.c_str(),
                destination_path.c_str(),
                &written,
                err.out_ptr()),
            std::move(err));
        return written;
    }

    Buffer memory_snapshot_attach(
        const std::string &case_id,
        const std::string &source_id,
        const std::string &workspace_dir) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_memory_snapshot_attach(
                ptr_,
                case_id.c_str(),
                source_id.c_str(),
                workspace_dir.c_str(),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

private:
    MartyrdomCore *ptr_ = nullptr;
};

/* ============================================================================
 * Live Session Handle (Session)
 * ============================================================================ */

struct SessionBinaryResult {
    Buffer meta_json;
    Buffer bytes;
};

class Session {
public:
    Session() noexcept = default;
    explicit Session(MartyrdomSession *raw) noexcept : ptr_(raw) {}

    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    Session(Session &&other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    Session &operator=(Session &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~Session() noexcept { reset(); }

    void reset() noexcept {
        if (ptr_) {
            martyrdom_session_free(ptr_);
            ptr_ = nullptr;
        }
    }

    explicit operator bool() const noexcept { return ptr_ != nullptr; }
    const MartyrdomSession *raw() const noexcept { return ptr_; }

    static Session connect(uint16_t port, const std::string &token) {
        MartyrdomSession *raw = nullptr;
        Error err;
        detail::throw_if_error(
            martyrdom_session_connect(port, token.c_str(), &raw, err.out_ptr()),
            std::move(err));
        return Session(raw);
    }

    static Session connect_env() {
        MartyrdomSession *raw = nullptr;
        Error err;
        detail::throw_if_error(
            martyrdom_session_connect_env(&raw, err.out_ptr()),
            std::move(err));
        return Session(raw);
    }

    Buffer call(
        const std::string &op,
        const std::optional<std::string> &params_json = std::nullopt,
        const std::optional<std::string> &secrets_json = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_session_call(
                ptr_,
                op.c_str(),
                detail::opt_cstr(params_json),
                detail::opt_cstr(secrets_json),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    SessionBinaryResult call_binary(
        const std::string &op,
        const std::optional<std::string> &params_json = std::nullopt,
        const std::optional<std::string> &secrets_json = std::nullopt) const {
        SessionBinaryResult out;
        Error err;
        detail::throw_if_error(
            martyrdom_session_call_binary(
                ptr_,
                op.c_str(),
                detail::opt_cstr(params_json),
                detail::opt_cstr(secrets_json),
                out.meta_json.out_ptr(),
                out.bytes.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    SecretBuffer call_secret(
        const std::string &op,
        const std::optional<std::string> &params_json = std::nullopt,
        const std::optional<std::string> &secrets_json = std::nullopt) const {
        SecretBuffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_session_call_secret(
                ptr_,
                op.c_str(),
                detail::opt_cstr(params_json),
                detail::opt_cstr(secrets_json),
                out.out_ptr(),
                err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer ui_get_state() const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_ui_get_state(ptr_, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer ui_navigate(const std::string &view) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_ui_navigate(ptr_, view.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer ui_select_case(const std::string &case_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_ui_select_case(ptr_, case_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer ui_select_source(const std::optional<std::string> &source_id = std::nullopt) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_ui_select_source(
                ptr_, detail::opt_cstr(source_id), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer ui_select_file(const std::string &file_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_ui_select_file(ptr_, file_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer ui_select_artifact(const std::string &artifact_id) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_ui_select_artifact(ptr_, artifact_id.c_str(), out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer ui_open_tool(const std::string &tool, bool open = true) const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_ui_open_tool(ptr_, tool.c_str(), open, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

    Buffer ui_refresh() const {
        Buffer out;
        Error err;
        detail::throw_if_error(
            martyrdom_ui_refresh(ptr_, out.out_ptr(), err.out_ptr()),
            std::move(err));
        return out;
    }

private:
    MartyrdomSession *ptr_ = nullptr;
};

} // namespace martyrdom

#endif /* MARTYRDOM_HPP */

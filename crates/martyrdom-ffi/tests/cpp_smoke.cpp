#include "martyrdom.hpp"

#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <thread>

namespace {

std::string extract_json_string(const std::string &json, const std::string &key) {
    const std::string pattern = "\"" + key + "\":\"";
    const size_t pos = json.find(pattern);
    if (pos == std::string::npos) {
        return {};
    }
    size_t i = pos + pattern.size();
    std::string out;
    while (i < json.size() && json[i] != '"') {
        if (json[i] == '\\' && i + 1 < json.size()) {
            ++i;
        }
        out.push_back(json[i++]);
    }
    return out;
}

std::string find_file_id_by_name(const std::string &files_json, const std::string &name) {
    const std::string pattern = "\"name\":\"" + name + "\"";
    const size_t pos = files_json.find(pattern);
    if (pos == std::string::npos) {
        return {};
    }
    const size_t obj_start = files_json.rfind('{', pos);
    if (obj_start == std::string::npos) {
        return {};
    }
    return extract_json_string(files_json.substr(obj_start), "id");
}

void write_file(const std::string &path, const std::string &content) {
    std::ofstream out(path, std::ios::binary);
    assert(out.good());
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    assert(out.good());
}

std::string read_file(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    assert(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 4) {
        std::cerr << "usage: " << argv[0] << " <workspace_dir> <evidence_dir> <techniques_root>\n";
        return 2;
    }

    const std::string workspace_dir = argv[1];
    const std::string evidence_dir = argv[2];
    const std::string techniques_root = argv[3];

    assert(martyrdom::abi_version() == MARTYRDOM_ABI_VERSION);
    assert(!martyrdom::version().empty());
    assert((martyrdom::capabilities() & MARTYRDOM_CAP_WORKBENCH) != 0);
    assert((martyrdom::capabilities() & MARTYRDOM_CAP_LIVE_SESSION) != 0);
    assert(martyrdom::status_name(MARTYRDOM_STATUS_OK) == "ok");
    assert(martyrdom::status_name(MARTYRDOM_STATUS_CANCELED) == "canceled");
    assert(martyrdom::status_name(MARTYRDOM_STATUS_FORBIDDEN) == "forbidden");

    // Live session connect validation must throw martyrdom::Exception
    bool threw_session_invalid = false;
    try {
        auto bad_session = martyrdom::Session::connect(0, "");
        (void)bad_session;
    } catch (const martyrdom::Exception &ex) {
        assert(ex.status() == MARTYRDOM_STATUS_INVALID_ARGUMENT);
        assert(ex.status_name() == "invalid_argument");
        threw_session_invalid = true;
    }
    assert(threw_session_invalid);

    bool threw_session_bad_token = false;
    try {
        auto bad_session = martyrdom::Session::connect(12345, "not-hex");
        (void)bad_session;
    } catch (const martyrdom::Exception &ex) {
        assert(ex.status() == MARTYRDOM_STATUS_INVALID_ARGUMENT);
        threw_session_bad_token = true;
    }
    assert(threw_session_bad_token);

    write_file(evidence_dir + "/cpp_note.txt", "C++17 RAII wrapper forensic fixture payload");

    const std::string cfg =
        "{\"dataDir\":\"" + workspace_dir +
        "\",\"techniqueRoot\":\"" + techniques_root +
        "\",\"techniqueDevRoot\":\"\"}";

    martyrdom::Core core = martyrdom::Core::open(cfg);
    assert(static_cast<bool>(core));

    // Runtime diagnostics
    auto diag = core.runtime_diagnostics();
    const std::string diag_str = diag.to_string();
    assert(diag_str.find("\"version\"") != std::string::npos);
    assert(diag_str.find("\"optionalTools\"") != std::string::npos);
    assert(diag_str.find("\"techniqueCount\"") != std::string::npos);

    // Open pull-based EventStream before creating case
    martyrdom::EventStream stream = core.open_event_stream(std::nullopt, 64);
    assert(static_cast<bool>(stream));
    auto empty_poll = stream.next(0);
    assert(!empty_poll.has_event && !empty_poll.closed);
    assert(stream.dropped() == 0);

    // Create case
    auto case_buf = core.create_case(
        R"({"name":"C++17 Smoke Case","number":"CPP-01","examiner":"RAII","description":"C++17 verification"})");
    const std::string case_id = extract_json_string(case_buf.to_string(), "id");
    assert(!case_id.empty());

    // Pull case.notice event from EventStream
    bool saw_notice = false;
    for (int i = 0; i < 40 && !saw_notice; ++i) {
        auto ev = stream.next(50);
        assert(!ev.closed);
        if (ev.has_event && ev.json.as_string_view().find("case.notice") != std::string_view::npos) {
            saw_notice = true;
        }
    }
    assert(saw_notice);
    stream.reset();

    // Create directory source and wait for ready
    const std::string src_req =
        "{\"name\":\"CPP Evidence\",\"path\":\"" + evidence_dir +
        "\",\"kind\":\"directory\",\"techniqueIds\":[]}";
    auto src_buf = core.create_source(case_id, src_req);
    const std::string source_id = extract_json_string(src_buf.to_string(), "id");
    assert(!source_id.empty());

    bool ready = false;
    for (int i = 0; i < 200; ++i) {
        auto s = core.get_source(case_id, source_id);
        if (s.as_string_view().find("\"status\":\"ready\"") != std::string_view::npos) {
            ready = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    assert(ready);

    // List files & O(1) get_file
    auto files = core.list_files(case_id);
    const std::string file_id = find_file_id_by_name(files.to_string(), "cpp_note.txt");
    assert(!file_id.empty());

    auto file_rec = core.get_file(case_id, file_id);
    assert(file_rec.as_string_view().find("cpp_note.txt") != std::string_view::npos);

    // Missing artifact -> NOT_FOUND exception
    bool threw_not_found = false;
    try {
        (void)core.get_artifact(case_id, "does-not-exist");
    } catch (const martyrdom::Exception &ex) {
        assert(ex.status() == MARTYRDOM_STATUS_NOT_FOUND);
        assert(ex.status_name() == "not_found");
        threw_not_found = true;
    }
    assert(threw_not_found);

    // Bounded read_file_range
    martyrdom::ContentSlice slice = core.read_file_range(case_id, file_id, 0, 1024);
    assert(slice.bytes_view() == "C++17 RAII wrapper forensic fixture payload");
    assert(slice.offset() == 0);
    assert(slice.total() == slice.bytes_size());

    // Bounded hex_search_file
    auto hex = core.hex_search_file(
        case_id, file_id, R"({"query":"RAII wrapper","mode":"text","startOffset":0,"maxMatches":4})");
    assert(hex.as_string_view().find("\"start\":6") != std::string_view::npos);

    // Investigation snapshot + page_items + get_item
    martyrdom::InvestigationSnapshot snap = core.load_investigation_snapshot(case_id);
    auto summary = snap.summary();
    assert(summary.as_string_view().find(case_id) != std::string_view::npos);

    auto page = snap.page_items(0, 10);
    assert(page.as_string_view().find("cpp_note.txt") != std::string_view::npos);
    assert(page.as_string_view().find("\"total\":") != std::string_view::npos);

    auto item = snap.get_item(source_id, file_id);
    assert(item.as_string_view().find("cpp_note.txt") != std::string_view::npos);

    auto missing_item = snap.get_item(source_id, "nonexistent");
    assert(missing_item.as_string_view() == "null");
    snap.reset();

    // Pre-canceled snapshot load must fail with MARTYRDOM_STATUS_CANCELED
    martyrdom::CancelToken canceled;
    canceled.cancel();
    assert(canceled.is_canceled());
    bool threw_canceled = false;
    try {
        auto unused_snap = core.load_investigation_snapshot(case_id, &canceled);
        (void)unused_snap;
    } catch (const martyrdom::Exception &ex) {
        assert(ex.status() == MARTYRDOM_STATUS_CANCELED);
        assert(ex.status_name() == "canceled");
        threw_canceled = true;
    }
    assert(threw_canceled);

    // Artifact taxonomy
    auto taxonomy = core.artifact_taxonomy(case_id, source_id);
    assert(taxonomy.as_string_view().find("\"categories\"") != std::string_view::npos);

    // Safe HTML parser (stateless)
    auto safe_html = martyrdom::parse_safe_html(
        "<!doctype html><html><head><title>Evidence Doc</title></head>"
        "<body><h1>Headline</h1><script>alert('xss')</script><p>Safe body text</p></body></html>");
    assert(safe_html.as_string_view().find("Evidence Doc") != std::string_view::npos);
    assert(safe_html.as_string_view().find("Safe body text") != std::string_view::npos);
    assert(safe_html.as_string_view().find("alert('xss')") == std::string_view::npos);

    // Technique selection planner
    auto plan_defaults = core.plan_technique_selection(
        "directory", R"({"preset":"defaults"})", case_id, source_id);
    assert(plan_defaults.as_string_view().find("\"sourceKind\":\"directory\"") != std::string_view::npos);
    assert(plan_defaults.as_string_view().find("\"runnable\"") != std::string_view::npos);

    auto plan_custom = core.plan_technique_selection(
        "directory", R"({"selection":["org.martyrdom.nonexistent"]})");
    assert(plan_custom.as_string_view().find("org.martyrdom.nonexistent") != std::string_view::npos);
    assert(plan_custom.as_string_view().find("\"unknown\"") != std::string_view::npos);

    // Notebook + atomic HTML report write (and noclobber conflict check)
    const std::string nb_entry =
        "{\"source\":\"" + source_id + "\",\"kind\":\"file\",\"id\":\"" + file_id +
        "\",\"title\":\"CPP Finding\",\"note\":\"Verified via martyrdom.hpp\"}";
    auto book = core.notebook_upsert(case_id, nb_entry);
    assert(book.as_string_view().find("CPP Finding") != std::string_view::npos);

    const std::string report_dir = workspace_dir + "_reports";
    mkdir(report_dir.c_str(), 0700);
    const std::string report_path = report_dir + "/report.html";
    auto written_path = core.report_write_html(
        case_id, report_path, R"({"title":"CPP Report","author":"RAII","includeNotes":true})");
    assert(!written_path.empty());
    const std::string html = read_file(written_path.to_string());
    assert(html.find("default-src 'none'") != std::string::npos);
    assert(html.find("CPP Finding") != std::string::npos);
    assert(html.find("Verified via martyrdom.hpp") != std::string::npos);

    // Second write to same path must fail closed with CONFLICT (noclobber)
    bool threw_conflict = false;
    try {
        (void)core.report_write_html(case_id, report_path);
    } catch (const martyrdom::Exception &ex) {
        assert(ex.status() == MARTYRDOM_STATUS_CONFLICT);
        threw_conflict = true;
    }
    assert(threw_conflict);

    // Cleanup
    core.delete_source(case_id, source_id);
    core.delete_case(case_id);
    core.reset();

    std::cout << "C++17 RAII smoke test passed!\n";
    return 0;
}

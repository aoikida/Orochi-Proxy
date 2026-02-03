#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {
constexpr uint32_t kCrcInit = 0xFFFFFFFFu;

const uint32_t kCrc32cTable[256] = {
    0x00000000u, 0xF26B8303u, 0xE13B70F7u, 0x1350F3F4u, 0xC79A971Fu,
    0x35F1141Cu, 0x26A1E7E8u, 0xD4CA64EBu, 0x8AD958CFu, 0x78B2DBCCu,
    0x6BE22838u, 0x9989AB3Bu, 0x4D43CFD0u, 0xBF284CD3u, 0xAC78BF27u,
    0x5E133C24u, 0x105EC76Fu, 0xE235446Cu, 0xF165B798u, 0x030E349Bu,
    0xD7C45070u, 0x25AFD373u, 0x36FF2087u, 0xC494A384u, 0x9A879FA0u,
    0x68EC1CA3u, 0x7BBCEF57u, 0x89D76C54u, 0x5D1D08BFu, 0xAF768BBCu,
    0xBC267848u, 0x4E4DFB4Bu, 0x20BD8EDEu, 0xD2D60DDDu, 0xC186FE29u,
    0x33ED7D2Au, 0xE72719C1u, 0x154C9AC2u, 0x061C6936u, 0xF477EA35u,
    0xAA64D611u, 0x580F5512u, 0x4B5FA6E6u, 0xB93425E5u, 0x6DFE410Eu,
    0x9F95C20Du, 0x8CC531F9u, 0x7EAEB2FAu, 0x30E349B1u, 0xC288CAB2u,
    0xD1D83946u, 0x23B3BA45u, 0xF779DEAEu, 0x05125DADu, 0x1642AE59u,
    0xE4292D5Au, 0xBA3A117Eu, 0x4851927Du, 0x5B016189u, 0xA96AE28Au,
    0x7DA08661u, 0x8FCB0562u, 0x9C9BF696u, 0x6EF07595u, 0x417B1DBCu,
    0xB3109EBFu, 0xA0406D4Bu, 0x522BEE48u, 0x86E18AA3u, 0x748A09A0u,
    0x67DAFA54u, 0x95B17957u, 0xCBA24573u, 0x39C9C670u, 0x2A993584u,
    0xD8F2B687u, 0x0C38D26Cu, 0xFE53516Fu, 0xED03A29Bu, 0x1F682198u,
    0x5125DAD3u, 0xA34E59D0u, 0xB01EAA24u, 0x42752927u, 0x96BF4DCCu,
    0x64D4CECFu, 0x77843D3Bu, 0x85EFBE38u, 0xDBFC821Cu, 0x2997011Fu,
    0x3AC7F2EBu, 0xC8AC71E8u, 0x1C661503u, 0xEE0D9600u, 0xFD5D65F4u,
    0x0F36E6F7u, 0x61C69362u, 0x93AD1061u, 0x80FDE395u, 0x72966096u,
    0xA65C047Du, 0x5437877Eu, 0x4767748Au, 0xB50CF789u, 0xEB1FCBADu,
    0x197448AEu, 0x0A24BB5Au, 0xF84F3859u, 0x2C855CB2u, 0xDEEEDFB1u,
    0xCDBE2C45u, 0x3FD5AF46u, 0x7198540Du, 0x83F3D70Eu, 0x90A324FAu,
    0x62C8A7F9u, 0xB602C312u, 0x44694011u, 0x5739B3E5u, 0xA55230E6u,
    0xFB410CC2u, 0x092A8FC1u, 0x1A7A7C35u, 0xE811FF36u, 0x3CDB9BDDu,
    0xCEB018DEu, 0xDDE0EB2Au, 0x2F8B6829u, 0x82F63B78u, 0x709DB87Bu,
    0x63CD4B8Fu, 0x91A6C88Cu, 0x456CAC67u, 0xB7072F64u, 0xA457DC90u,
    0x563C5F93u, 0x082F63B7u, 0xFA44E0B4u, 0xE9141340u, 0x1B7F9043u,
    0xCFB5F4A8u, 0x3DDE77ABu, 0x2E8E845Fu, 0xDCE5075Cu, 0x92A8FC17u,
    0x60C37F14u, 0x73938CE0u, 0x81F80FE3u, 0x55326B08u, 0xA759E80Bu,
    0xB4091BFFu, 0x466298FCu, 0x1871A4D8u, 0xEA1A27DBu, 0xF94AD42Fu,
    0x0B21572Cu, 0xDFEB33C7u, 0x2D80B0C4u, 0x3ED04330u, 0xCCBBC033u,
    0xA24BB5A6u, 0x502036A5u, 0x4370C551u, 0xB11B4652u, 0x65D122B9u,
    0x97BAA1BAu, 0x84EA524Eu, 0x7681D14Du, 0x2892ED69u, 0xDAF96E6Au,
    0xC9A99D9Eu, 0x3BC21E9Du, 0xEF087A76u, 0x1D63F975u, 0x0E330A81u,
    0xFC588982u, 0xB21572C9u, 0x407EF1CAu, 0x532E023Eu, 0xA145813Du,
    0x758FE5D6u, 0x87E466D5u, 0x94B49521u, 0x66DF1622u, 0x38CC2A06u,
    0xCAA7A905u, 0xD9F75AF1u, 0x2B9CD9F2u, 0xFF56BD19u, 0x0D3D3E1Au,
    0x1E6DCDEEu, 0xEC064EEDu, 0xC38D26C4u, 0x31E6A5C7u, 0x22B65633u,
    0xD0DDD530u, 0x0417B1DBu, 0xF67C32D8u, 0xE52CC12Cu, 0x1747422Fu,
    0x49547E0Bu, 0xBB3FFD08u, 0xA86F0EFCu, 0x5A048DFFu, 0x8ECEE914u,
    0x7CA56A17u, 0x6FF599E3u, 0x9D9E1AE0u, 0xD3D3E1ABu, 0x21B862A8u,
    0x32E8915Cu, 0xC083125Fu, 0x144976B4u, 0xE622F5B7u, 0xF5720643u,
    0x07198540u, 0x590AB964u, 0xAB613A67u, 0xB831C993u, 0x4A5A4A90u,
    0x9E902E7Bu, 0x6CFBAD78u, 0x7FAB5E8Cu, 0x8DC0DD8Fu, 0xE330A81Au,
    0x115B2B19u, 0x020BD8EDu, 0xF0605BEEu, 0x24AA3F05u, 0xD6C1BC06u,
    0xC5914FF2u, 0x37FACCF1u, 0x69E9F0D5u, 0x9B8273D6u, 0x88D28022u,
    0x7AB90321u, 0xAE7367CAu, 0x5C18E4C9u, 0x4F48173Du, 0xBD23943Eu,
    0xF36E6F75u, 0x0105EC76u, 0x12551F82u, 0xE03E9C81u, 0x34F4F86Au,
    0xC69F7B69u, 0xD5CF889Du, 0x27A40B9Eu, 0x79B737BAu, 0x8BDCB4B9u,
    0x988C474Du, 0x6AE7C44Eu, 0xBE2DA0A5u, 0x4C4623A6u, 0x5F16D052u,
    0xAD7D5351u
};

uint32_t crc32c_compute(const uint8_t *data, size_t len) {
    uint32_t crc = kCrcInit;
    for (size_t i = 0; i < len; ++i) {
        crc = kCrc32cTable[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    }
    return ~crc;
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string trim(const std::string &s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        start++;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        end--;
    }
    return s.substr(start, end - start);
}

bool send_all(int fd, const uint8_t *data, size_t len) {
    while (len > 0) {
        ssize_t n = send(fd, data, len, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        data += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

bool find_header_end(const std::vector<uint8_t> &buf, size_t *pos) {
    if (buf.size() < 4) return false;
    for (size_t i = 0; i + 3 < buf.size(); ++i) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            *pos = i;
            return true;
        }
    }
    return false;
}

struct Header {
    std::string name;
    std::string value;
    std::string name_lower;
};

struct HttpRequest {
    std::string method;
    std::string target;
    std::string version;
    std::vector<Header> headers;
    std::vector<uint8_t> body;
};

struct HttpResponse {
    std::string status_line;
    std::vector<Header> headers;
    std::vector<uint8_t> body;
    std::string crc_header;
    bool chunked = false;
};

bool parse_request_from_buffer(std::vector<uint8_t> &buf, HttpRequest &req) {
    size_t header_end = 0;
    if (!find_header_end(buf, &header_end)) {
        return false;
    }

    std::string header_block(reinterpret_cast<const char *>(buf.data()), header_end + 2);
    std::istringstream iss(header_block);
    std::string line;

    if (!std::getline(iss, line)) {
        return false;
    }
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::istringstream start(line);
    if (!(start >> req.method >> req.target >> req.version)) {
        return false;
    }

    req.headers.clear();
    size_t content_length = 0;
    bool has_content_length = false;
    while (std::getline(iss, line)) {
        if (line == "\r" || line.empty()) {
            break;
        }
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        Header h;
        h.name = line.substr(0, colon);
        h.value = trim(line.substr(colon + 1));
        h.name_lower = to_lower(h.name);
        if (h.name_lower == "content-length") {
            try {
                content_length = static_cast<size_t>(std::stoul(h.value));
                has_content_length = true;
            } catch (...) {
                return false;
            }
        }
        req.headers.push_back(std::move(h));
    }

    size_t body_start = header_end + 4;
    size_t needed = has_content_length ? content_length : 0;
    if (buf.size() < body_start + needed) {
        return false;
    }
    req.body.assign(buf.begin() + static_cast<long>(body_start),
                    buf.begin() + static_cast<long>(body_start + needed));

    buf.erase(buf.begin(), buf.begin() + static_cast<long>(body_start + needed));
    return true;
}

bool parse_response_from_buffer(std::vector<uint8_t> &buf, HttpResponse &resp) {
    size_t header_end = 0;
    if (!find_header_end(buf, &header_end)) {
        return false;
    }

    std::string header_block(reinterpret_cast<const char *>(buf.data()), header_end + 2);
    std::istringstream iss(header_block);
    std::string line;

    if (!std::getline(iss, resp.status_line)) {
        return false;
    }
    if (!resp.status_line.empty() && resp.status_line.back() == '\r') {
        resp.status_line.pop_back();
    }

    resp.headers.clear();
    resp.crc_header.clear();
    resp.chunked = false;
    size_t content_length = 0;
    bool has_content_length = false;

    while (std::getline(iss, line)) {
        if (line == "\r" || line.empty()) {
            break;
        }
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        Header h;
        h.name = line.substr(0, colon);
        h.value = trim(line.substr(colon + 1));
        h.name_lower = to_lower(h.name);
        if (h.name_lower == "content-length") {
            try {
                content_length = static_cast<size_t>(std::stoul(h.value));
                has_content_length = true;
            } catch (...) {
                return false;
            }
        } else if (h.name_lower == "transfer-encoding") {
            if (to_lower(h.value).find("chunked") != std::string::npos) {
                resp.chunked = true;
            }
        } else if (h.name_lower == "x-sei-crc") {
            resp.crc_header = h.value;
        }
        resp.headers.push_back(std::move(h));
    }

    size_t body_start = header_end + 4;
    if (resp.chunked) {
        size_t pos = body_start;
        std::vector<uint8_t> decoded;
        while (true) {
            size_t line_end = std::string::npos;
            for (size_t i = pos; i + 1 < buf.size(); ++i) {
                if (buf[i] == '\r' && buf[i + 1] == '\n') {
                    line_end = i;
                    break;
                }
            }
            if (line_end == std::string::npos) {
                return false;
            }
            std::string size_line(reinterpret_cast<const char *>(buf.data() + pos),
                                  line_end - pos);
            auto semicolon = size_line.find(';');
            if (semicolon != std::string::npos) size_line = size_line.substr(0, semicolon);
            size_t chunk_size = 0;
            try {
                chunk_size = static_cast<size_t>(std::stoul(size_line, nullptr, 16));
            } catch (...) {
                return false;
            }
            pos = line_end + 2;
            if (chunk_size == 0) {
                bool found_end = false;
                while (true) {
                    size_t trailer_end = std::string::npos;
                    for (size_t i = pos; i + 1 < buf.size(); ++i) {
                        if (buf[i] == '\r' && buf[i + 1] == '\n') {
                            trailer_end = i;
                            break;
                        }
                    }
                    if (trailer_end == std::string::npos) {
                        return false;
                    }
                    if (trailer_end == pos) {
                        pos = trailer_end + 2;
                        found_end = true;
                        break;
                    }
                    pos = trailer_end + 2;
                }
                if (!found_end) return false;
                resp.body = std::move(decoded);
                buf.erase(buf.begin(), buf.begin() + static_cast<long>(pos));
                return true;
            }
            if (buf.size() < pos + chunk_size + 2) {
                return false;
            }
            decoded.insert(decoded.end(), buf.begin() + static_cast<long>(pos),
                           buf.begin() + static_cast<long>(pos + chunk_size));
            pos += chunk_size;
            if (buf[pos] != '\r' || buf[pos + 1] != '\n') {
                return false;
            }
            pos += 2;
        }
    } else {
        size_t needed = has_content_length ? content_length : 0;
        if (!has_content_length) {
            return false;
        }
        if (buf.size() < body_start + needed) {
            return false;
        }
        resp.body.assign(buf.begin() + static_cast<long>(body_start),
                         buf.begin() + static_cast<long>(body_start + needed));
        buf.erase(buf.begin(), buf.begin() + static_cast<long>(body_start + needed));
        return true;
    }
}

std::string format_crc_hex(uint32_t crc) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08x", crc);
    return std::string(buf);
}

uint32_t parse_crc_hex(const std::string &s, bool *ok) {
    char *end = nullptr;
    unsigned long val = std::strtoul(s.c_str(), &end, 16);
    if (end == s.c_str() || *end != '\0') {
        *ok = false;
        return 0;
    }
    *ok = true;
    return static_cast<uint32_t>(val);
}

std::string build_request_bytes(const HttpRequest &req, const std::string &crc_hex) {
    std::ostringstream oss;
    oss << req.method << ' ' << req.target << ' ' << req.version << "\r\n";
    bool has_crc = false;
    for (const auto &h : req.headers) {
        if (h.name_lower == "x-sei-crc") {
            has_crc = true;
            continue;
        }
        oss << h.name << ": " << h.value << "\r\n";
    }
    oss << "X-SEI-CRC: " << crc_hex << "\r\n";
    oss << "\r\n";
    std::string head = oss.str();
    std::string out = head;
    out.append(reinterpret_cast<const char *>(req.body.data()), req.body.size());
    (void)has_crc;
    return out;
}

std::string build_response_bytes(const HttpResponse &resp) {
    std::ostringstream oss;
    oss << resp.status_line << "\r\n";
    bool wrote_len = false;
    for (const auto &h : resp.headers) {
        if (h.name_lower == "x-sei-crc") continue;
        if (h.name_lower == "transfer-encoding") continue;
        if (h.name_lower == "content-length") continue;
        oss << h.name << ": " << h.value << "\r\n";
    }
    oss << "Content-Length: " << resp.body.size() << "\r\n";
    wrote_len = true;
    (void)wrote_len;
    oss << "\r\n";
    std::string head = oss.str();
    std::string out = head;
    out.append(reinterpret_cast<const char *>(resp.body.data()), resp.body.size());
    return out;
}

int create_listen_socket(const std::string &host, const std::string &port) {
    struct addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    struct addrinfo *res = nullptr;
    int rc = getaddrinfo(host.empty() ? nullptr : host.c_str(), port.c_str(), &hints, &res);
    if (rc != 0) {
        std::cerr << "getaddrinfo listen: " << gai_strerror(rc) << "\n";
        return -1;
    }

    int listen_fd = -1;
    for (struct addrinfo *p = res; p != nullptr; p = p->ai_next) {
        listen_fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (listen_fd < 0) {
            continue;
        }
        int yes = 1;
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        if (bind(listen_fd, p->ai_addr, p->ai_addrlen) == 0) {
            if (listen(listen_fd, 128) == 0) {
                break;
            }
        }
        close(listen_fd);
        listen_fd = -1;
    }
    freeaddrinfo(res);
    return listen_fd;
}

int connect_backend(const std::string &host, const std::string &port) {
    struct addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = nullptr;
    int rc = getaddrinfo(host.c_str(), port.c_str(), &hints, &res);
    if (rc != 0) {
        std::cerr << "getaddrinfo backend: " << gai_strerror(rc) << "\n";
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

void handle_connection(int client_fd, const std::string &backend_host, const std::string &backend_port) {
    int server_fd = connect_backend(backend_host, backend_port);
    if (server_fd < 0) {
        std::cerr << "failed to connect backend\n";
        close(client_fd);
        return;
    }

    bool corrupt_response = false;
    if (const char *env = std::getenv("PROXY_CORRUPT_RESPONSE")) {
        if (env[0] == '1') corrupt_response = true;
    }

    std::vector<uint8_t> client_buf;
    std::vector<uint8_t> server_buf;
    client_buf.reserve(8192);
    server_buf.reserve(8192);

    uint8_t tmp[4096];

    while (true) {
        HttpRequest req;
        while (!parse_request_from_buffer(client_buf, req)) {
            ssize_t n = recv(client_fd, tmp, sizeof(tmp), 0);
            if (n <= 0) {
                close(client_fd);
                close(server_fd);
                return;
            }
            client_buf.insert(client_buf.end(), tmp, tmp + n);
        }

        std::string method_for_crc = req.method;
        if (method_for_crc == "HEAD") {
            method_for_crc = "GET";
        }
        std::string target = req.target;
        auto frag = target.find('#');
        if (frag != std::string::npos) target = target.substr(0, frag);
        std::string crc_input = method_for_crc + " " + target;
        uint32_t crc = crc32c_compute(reinterpret_cast<const uint8_t *>(crc_input.data()), crc_input.size());
        std::string crc_hex = format_crc_hex(crc);

        std::string out_req = build_request_bytes(req, crc_hex);
        if (!send_all(server_fd, reinterpret_cast<const uint8_t *>(out_req.data()), out_req.size())) {
            break;
        }

        HttpResponse resp;
        while (!parse_response_from_buffer(server_buf, resp)) {
            ssize_t n = recv(server_fd, tmp, sizeof(tmp), 0);
            if (n <= 0) {
                close(client_fd);
                close(server_fd);
                return;
            }
            server_buf.insert(server_buf.end(), tmp, tmp + n);
        }

        bool ok = false;
        uint32_t expected_crc = parse_crc_hex(resp.crc_header, &ok);
        if (!ok) {
            std::cerr << "Missing or invalid X-SEI-CRC header\n";
            break;
        }
        if (corrupt_response) {
            expected_crc ^= 0x1u;
            corrupt_response = false;
        }
        uint32_t calc_crc = crc32c_compute(resp.body.data(), resp.body.size());
        if (expected_crc != calc_crc) {
            std::cerr << "CRC mismatch, closing connection\n";
            break;
        }

        std::string out_resp = build_response_bytes(resp);
        if (!send_all(client_fd, reinterpret_cast<const uint8_t *>(out_resp.data()), out_resp.size())) {
            break;
        }
    }

    close(client_fd);
    close(server_fd);
}

}  // namespace

int main(int argc, char **argv) {
    std::string listen_host = "127.0.0.1";
    std::string listen_port = "8081";
    std::string backend_host = "127.0.0.1";
    std::string backend_port = "8080";

    if (argc == 5) {
        listen_host = argv[1];
        listen_port = argv[2];
        backend_host = argv[3];
        backend_port = argv[4];
    } else if (argc != 1) {
        std::cerr << "Usage: " << argv[0] << " [listen_host listen_port backend_host backend_port]\n";
        return 1;
    }

    int listen_fd = create_listen_socket(listen_host, listen_port);
    if (listen_fd < 0) {
        std::cerr << "failed to bind/listen\n";
        return 1;
    }

    std::cerr << "http proxy listening on " << listen_host << ':' << listen_port
              << " -> " << backend_host << ':' << backend_port << "\n";

    while (true) {
        struct sockaddr_storage addr;
        socklen_t addrlen = sizeof(addr);
        int client_fd = accept(listen_fd, reinterpret_cast<struct sockaddr *>(&addr), &addrlen);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            std::cerr << "accept failed\n";
            break;
        }
        std::thread([client_fd, backend_host, backend_port]() {
            handle_connection(client_fd, backend_host, backend_port);
        }).detach();
    }

    close(listen_fd);
    return 0;
}

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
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

std::vector<std::string> split_tokens(const std::string &line) {
    std::istringstream iss(line);
    std::vector<std::string> tokens;
    std::string tok;
    while (iss >> tok) {
        tokens.push_back(tok);
    }
    return tokens;
}

bool parse_value_bytes(const std::string &line, size_t *out_bytes) {
    auto tokens = split_tokens(line);
    if (tokens.size() < 4) {
        return false;
    }
    try {
        *out_bytes = static_cast<size_t>(std::stoul(tokens[3]));
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_request_bytes(const std::string &line, size_t *out_bytes) {
    auto tokens = split_tokens(line);
    if (tokens.size() < 5) {
        return false;
    }
    try {
        *out_bytes = static_cast<size_t>(std::stoul(tokens[4]));
        return true;
    } catch (...) {
        return false;
    }
}

bool is_value_command(const std::string &cmd) {
    return cmd == "set" || cmd == "add" || cmd == "replace" || cmd == "append" ||
           cmd == "prepend" || cmd == "cas";
}

struct RequestParser {
    enum class State { Line, Value };
    State state = State::Line;
    size_t expected_value = 0;

    bool consume(std::vector<uint8_t> &buf, int server_fd, std::atomic<bool> &running) {
        size_t pos = 0;
        while (pos < buf.size()) {
            if (state == State::Line) {
                auto it = std::find(buf.begin() + static_cast<long>(pos), buf.end(), '\n');
                if (it == buf.end()) {
                    break;
                }
                size_t newline_idx = static_cast<size_t>(it - buf.begin());
                size_t line_end = newline_idx;
                if (line_end > pos && buf[line_end - 1] == '\r') {
                    line_end--;
                }
                size_t line_len = line_end - pos;
                uint32_t crc = crc32c_compute(buf.data() + pos, line_len);
                if (!send_all(server_fd, reinterpret_cast<uint8_t *>(&crc), sizeof(crc))) {
                    running.store(false);
                    return false;
                }
                if (!send_all(server_fd, buf.data() + pos, newline_idx - pos + 1)) {
                    running.store(false);
                    return false;
                }

                std::string line(reinterpret_cast<const char *>(buf.data() + pos), line_len);
                auto tokens = split_tokens(line);
                if (!tokens.empty() && is_value_command(tokens[0])) {
                    size_t bytes = 0;
                    if (!parse_request_bytes(line, &bytes)) {
                        running.store(false);
                        return false;
                    }
                    expected_value = bytes + 2;
                    state = State::Value;
                }
                pos = newline_idx + 1;
            } else {
                if (buf.size() - pos < expected_value) {
                    break;
                }
                uint32_t crc = crc32c_compute(buf.data() + pos, expected_value);
                if (!send_all(server_fd, reinterpret_cast<uint8_t *>(&crc), sizeof(crc))) {
                    running.store(false);
                    return false;
                }
                if (!send_all(server_fd, buf.data() + pos, expected_value)) {
                    running.store(false);
                    return false;
                }
                pos += expected_value;
                state = State::Line;
            }
        }
        if (pos > 0) {
            buf.erase(buf.begin(), buf.begin() + static_cast<long>(pos));
        }
        return true;
    }
};

struct ResponseParser {
    enum class State { Line, Value, Trailer };
    State state = State::Line;
    bool in_multiline = false;
    size_t expected_value = 0;
    std::vector<uint8_t> response;
    bool corrupt_next_crc = false;

    bool consume(std::vector<uint8_t> &buf, int client_fd, std::atomic<bool> &running) {
        size_t pos = 0;
        while (pos < buf.size()) {
            if (state == State::Line) {
                auto it = std::find(buf.begin() + static_cast<long>(pos), buf.end(), '\n');
                if (it == buf.end()) {
                    break;
                }
                size_t newline_idx = static_cast<size_t>(it - buf.begin());
                size_t line_end = newline_idx;
                if (line_end > pos && buf[line_end - 1] == '\r') {
                    line_end--;
                }
                size_t line_len = line_end - pos;
                response.insert(response.end(), buf.begin() + static_cast<long>(pos),
                                buf.begin() + static_cast<long>(newline_idx + 1));

                std::string line(reinterpret_cast<const char *>(buf.data() + pos), line_len);
                if (line == "END") {
                    state = State::Trailer;
                } else if (line.rfind("VALUE ", 0) == 0) {
                    size_t bytes = 0;
                    if (!parse_value_bytes(line, &bytes)) {
                        running.store(false);
                        return false;
                    }
                    expected_value = bytes + 2;
                    in_multiline = true;
                    state = State::Value;
                } else if (line.rfind("STAT ", 0) == 0 || line.rfind("ITEM ", 0) == 0) {
                    in_multiline = true;
                } else if (!in_multiline) {
                    state = State::Trailer;
                }
                pos = newline_idx + 1;
            } else if (state == State::Value) {
                if (buf.size() - pos < expected_value) {
                    break;
                }
                response.insert(response.end(), buf.begin() + static_cast<long>(pos),
                                buf.begin() + static_cast<long>(pos + expected_value));
                pos += expected_value;
                state = State::Line;
            } else {
                if (buf.size() - pos < sizeof(uint32_t)) {
                    break;
                }
                uint32_t wire_crc = 0;
                std::memcpy(&wire_crc, buf.data() + pos, sizeof(uint32_t));
                if (corrupt_next_crc) {
                    wire_crc ^= 0x1u;
                    corrupt_next_crc = false;
                }
                uint32_t calc_crc = crc32c_compute(response.data(), response.size());
                if (wire_crc != calc_crc) {
                    std::cerr << "CRC mismatch, closing connection\n";
                    running.store(false);
                    return false;
                }
                if (!send_all(client_fd, response.data(), response.size())) {
                    running.store(false);
                    return false;
                }
                response.clear();
                in_multiline = false;
                state = State::Line;
                pos += sizeof(uint32_t);
            }
        }
        if (pos > 0) {
            buf.erase(buf.begin(), buf.begin() + static_cast<long>(pos));
        }
        return true;
    }
};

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

struct ConnCtx {
    int client_fd = -1;
    int server_fd = -1;
    std::atomic<bool> running{true};
};

void client_to_server(ConnCtx *ctx) {
    RequestParser parser;
    std::vector<uint8_t> buf;
    buf.reserve(8192);

    uint8_t tmp[4096];
    while (ctx->running.load()) {
        ssize_t n = recv(ctx->client_fd, tmp, sizeof(tmp), 0);
        if (n <= 0) {
            ctx->running.store(false);
            shutdown(ctx->server_fd, SHUT_RDWR);
            shutdown(ctx->client_fd, SHUT_RDWR);
            break;
        }
        buf.insert(buf.end(), tmp, tmp + n);
        if (!parser.consume(buf, ctx->server_fd, ctx->running)) {
            shutdown(ctx->server_fd, SHUT_RDWR);
            shutdown(ctx->client_fd, SHUT_RDWR);
            break;
        }
    }
}

void server_to_client(ConnCtx *ctx) {
    ResponseParser parser;
    if (const char *env = std::getenv("PROXY_CORRUPT_RESPONSE")) {
        if (env[0] == '1') {
            parser.corrupt_next_crc = true;
        }
    }
    std::vector<uint8_t> buf;
    buf.reserve(8192);

    uint8_t tmp[4096];
    while (ctx->running.load()) {
        ssize_t n = recv(ctx->server_fd, tmp, sizeof(tmp), 0);
        if (n <= 0) {
            ctx->running.store(false);
            shutdown(ctx->server_fd, SHUT_RDWR);
            shutdown(ctx->client_fd, SHUT_RDWR);
            break;
        }
        buf.insert(buf.end(), tmp, tmp + n);
        if (!parser.consume(buf, ctx->client_fd, ctx->running)) {
            shutdown(ctx->server_fd, SHUT_RDWR);
            shutdown(ctx->client_fd, SHUT_RDWR);
            break;
        }
    }
}

void handle_connection(int client_fd, const std::string &backend_host, const std::string &backend_port) {
    int server_fd = connect_backend(backend_host, backend_port);
    if (server_fd < 0) {
        std::cerr << "failed to connect backend\n";
        close(client_fd);
        return;
    }

    ConnCtx ctx;
    ctx.client_fd = client_fd;
    ctx.server_fd = server_fd;

    std::thread t1(client_to_server, &ctx);
    std::thread t2(server_to_client, &ctx);

    t1.join();
    t2.join();

    close(client_fd);
    close(server_fd);
}

}  // namespace

int main(int argc, char **argv) {
    std::string listen_host = "127.0.0.1";
    std::string listen_port = "11212";
    std::string backend_host = "127.0.0.1";
    std::string backend_port = "11211";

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

    std::cerr << "proxy listening on " << listen_host << ":" << listen_port
              << " -> " << backend_host << ":" << backend_port << "\n";

    while (true) {
        struct sockaddr_storage addr;
        socklen_t addrlen = sizeof(addr);
        int client_fd = accept(listen_fd, reinterpret_cast<struct sockaddr *>(&addr), &addrlen);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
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

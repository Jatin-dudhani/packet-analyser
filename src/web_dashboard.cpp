#include "web_dashboard.h"
#include <iostream>
#include <sstream>
#include <cstring>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>

WebDashboard::WebDashboard(int port, StatsProvider provider, int keepalive_sec)
    : port_(port), keepalive_sec_(keepalive_sec), stats_provider_(std::move(provider)) {}

WebDashboard::~WebDashboard() {
    stop();
}

bool WebDashboard::start() {
    if (port_ <= 0 || running_) return false;
    running_ = true;
    thread_ = std::thread(&WebDashboard::serverThread, this);
    return true;
}

void WebDashboard::stop() {
    if (!running_) return;
    running_ = false;
    if (server_socket_ >= 0) {
#ifdef _WIN32
        closesocket(server_socket_);
#else
        close(server_socket_);
#endif
        server_socket_ = -1;
    }
    if (thread_.joinable()) {
        thread_.join();
    }
}

void WebDashboard::serverThread() {
    int port = port_;
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == INVALID_SOCKET) { std::cerr << "[WebDashboard] socket failed\n"; WSACleanup(); running_ = false; return; }
#else
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { std::cerr << "[WebDashboard] socket failed\n"; running_ = false; return; }
#endif

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));

    struct sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "[WebDashboard] bind failed port=" << port << "\n";
#ifdef _WIN32
        closesocket(fd); WSACleanup();
#else
        close(fd);
#endif
        running_ = false; return;
    }

    if (listen(fd, 5) < 0) {
        std::cerr << "[WebDashboard] listen failed\n";
#ifdef _WIN32
        closesocket(fd); WSACleanup();
#else
        close(fd);
#endif
        running_ = false; return;
    }

    server_socket_ = fd;
    std::cout << "[WebDashboard] Listening at http://localhost:" << port << "\n";

    while (running_) {
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(fd, &readfds);
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 500000;
        int sel = select(fd + 1, &readfds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
#ifdef _WIN32
        int cfd = accept(fd, (struct sockaddr*)&cli, &clen);
        if (cfd == INVALID_SOCKET) continue;
#else
        int cfd = accept(fd, (struct sockaddr*)&cli, &clen);
        if (cfd < 0) continue;
#endif

        char buf[4096];
        ssize_t n = 0;
        {
            fd_set readfds2;
            FD_ZERO(&readfds2);
            FD_SET(cfd, &readfds2);
            struct timeval tv2;
            tv2.tv_sec = 0;
            tv2.tv_usec = 30000;
            if (select(cfd + 1, &readfds2, nullptr, nullptr, &tv2) > 0) {
                n = read(cfd, buf, sizeof(buf) - 1);
            }
        }

        if (n > 0) {
            buf[n] = 0;
            bool valid = true;
            for (ssize_t i = 0; i < n && valid; i++) {
                char c = buf[i];
                if (c != '\r' && c != '\n' && c != '\t' && (c < 32 || c > 126))
                    valid = false;
            }

            if (valid) {
                std::string req(buf), meth, path, ver;
                std::istringstream(req) >> meth >> path >> ver;
                if (path.size() > 256) path = "/";

                std::string body, ctype;
                int status = 200;
                if (meth == "GET") {
                    if (path == "/" || path == "/index.html") {
                        body = dashboard_html_;
                        ctype = "text/html";
                    } else if (path == "/stats") {
                        body = stats_provider_();
                        ctype = "application/json";
                    } else {
                        status = 404;
                        body = "<h1>404 Not Found</h1>";
                        ctype = "text/html";
                    }
                } else {
                    status = 405;
                    body = "<h1>405 Method Not Allowed</h1>";
                    ctype = "text/html";
                }

                std::ostringstream resp;
                resp << "HTTP/1.1 " << status << " OK\r\n"
                     << "Content-Type: " << ctype << "\r\n"
                     << "Content-Length: " << body.size() << "\r\n"
                     << "Connection: close\r\n"
                     << "Access-Control-Allow-Origin: *\r\n\r\n"
                     << body;
                std::string r = resp.str();
                write(cfd, r.data(), r.size());
            } else {
                const char* bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                write(cfd, bad, strlen(bad));
            }
        }

#ifdef _WIN32
        closesocket(cfd);
#else
        close(cfd);
#endif
    }

#ifdef _WIN32
    closesocket(fd); WSACleanup();
#else
    close(fd);
#endif
    server_socket_ = -1;
    running_ = false;
}

const std::string WebDashboard::dashboard_html_ = R"raw(<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>DPI Dashboard</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f172a;color:#e2e8f0;padding:20px}
h1{font-size:1.5rem;margin-bottom:20px;color:#38bdf8}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin-bottom:24px}
.card{background:#1e293b;border-radius:12px;padding:16px;border:1px solid #334155}
.card .l{font-size:0.75rem;text-transform:uppercase;color:#94a3b8}
.card .v{font-size:1.75rem;font-weight:700;margin-top:4px}
.card .v.blue{color:#38bdf8}.card .v.green{color:#4ade80}.card .v.red{color:#f87171}.card .v.yellow{color:#fbbf24}
.charts{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.box{background:#1e293b;border-radius:12px;padding:16px;border:1px solid #334155}
.box h2{font-size:.9rem;margin-bottom:12px;color:#94a3b8}
canvas{width:100%!important;height:200px!important}
.sb{margin-bottom:16px;padding:8px 16px;border-radius:8px;font-size:.85rem}
.sb.on{background:#064e3b;color:#6ee7b7;border:1px solid #065f46}
.sb.off{background:#7f1d1d;color:#fca5a5;border:1px solid #991b1b}
@media(max-width:768px){.charts{grid-template-columns:1fr}}
</style></head><body>
<h1>DPI Engine Dashboard</h1>
<div id="sb" class="sb on">Running</div>
<div class="cards">
<div class="card"><div class="l">Packets</div><div id="total" class="v blue">0</div></div>
<div class="card"><div class="l">Forwarded</div><div id="fwd" class="v green">0</div></div>
<div class="card"><div class="l">Dropped</div><div id="drop" class="v red">0</div></div>
<div class="card"><div class="l">Rate</div><div id="rate" class="v yellow">0/s</div></div>
</div>
<div class="charts">
<div class="box"><h2>Packet Rate</h2><canvas id="rc"></canvas></div>
<div class="box"><h2>Applications</h2><canvas id="ac"></canvas></div>
</div>
<script>
let rd=[],rc=document.getElementById('rc').getContext('2d'),ac=document.getElementById('ac').getContext('2d');
function drc(){let w=rc.canvas.width=rc.canvas.clientWidth||400,h=rc.canvas.height=200;rc.clearRect(0,0,w,h);let m=Math.max(...rd,1),bw=w/30;rc.fillStyle='#38bdf8';for(let i=0;i<rd.length;i++){let bh=(rd[i]/m)*(h-20);rc.fillRect(i*bw,h-10-bh,bw-1,bh)}}
function dac(d){let w=ac.canvas.width=ac.canvas.clientWidth||400,h=ac.canvas.height=200;ac.clearRect(0,0,w,h);if(!d||!d.length){ac.fillStyle='#64748b';ac.font='14px sans-serif';ac.textAlign='center';ac.fillText('No data',w/2,h/2);return}
let cl=['#38bdf8','#4ade80','#f87171','#fbbf24','#a78bfa','#f472b6','#34d399','#fb923c'],tt=d.reduce((s,x)=>s+x.count,0)||1,x=10,y=10,mw=w-20;for(let i=0;i<d.length;i++){let bw=(d[i].count/tt)*mw;ac.fillStyle=cl[i%cl.length];ac.fillRect(x,y,Math.max(bw,2),20);ac.fillStyle='#e2e8f0';ac.font='11px sans-serif';ac.textAlign='left';ac.fillText(d[i].app+' ('+d[i].pct+'%)',x+4,y+14);y+=24;if(y>h-10)break}}
async function ref(){try{let r=await fetch('/stats'),d=await r.json();document.getElementById('total').textContent=d.total_packets;document.getElementById('fwd').textContent=d.forwarded_packets;document.getElementById('drop').textContent=d.dropped_packets;document.getElementById('rate').textContent=Math.round(d.forwarded_packets/(rd.length||1))+'/s';let sb=document.getElementById('sb');sb.className='sb on';sb.textContent='Running';rd.push(d.forwarded_packets);if(rd.length>30)rd.shift();drc();if(d.applications)dac(d.applications)}catch(e){}}setInterval(ref,1000);ref();
</script></body></html>)raw";

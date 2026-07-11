#ifndef WEB_DASHBOARD_H
#define WEB_DASHBOARD_H

#include <string>
#include <thread>
#include <atomic>
#include <functional>

class WebDashboard {
public:
    using StatsProvider = std::function<std::string()>;

    WebDashboard(int port, StatsProvider provider, int keepalive_sec = 60);
    ~WebDashboard();

    WebDashboard(const WebDashboard&) = delete;
    WebDashboard& operator=(const WebDashboard&) = delete;

    bool start();
    void stop();
    bool isRunning() const { return running_; }

private:
    int port_;
    int keepalive_sec_;
    StatsProvider stats_provider_;
    std::thread thread_;
    std::atomic<bool> running_{false};
    int server_socket_ = -1;

    void serverThread();
    static const std::string dashboard_html_;
};

#endif // WEB_DASHBOARD_H

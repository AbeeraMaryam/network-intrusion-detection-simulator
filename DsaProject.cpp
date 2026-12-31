#define _CRT_SECURE_NO_WARNINGS
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <windowsx.h>
#include <objidl.h>
#include <algorithm>
using std::min;
using std::max;
#include <gdiplus.h>
#include <string>
#include <vector>
#include <queue>
#include <stack>
#include <set>
#include <unordered_map>
#include <fstream>
#include <iostream>
#include <sstream>
#include <functional>
#include <ctime>
#include <cstdlib>
#include <cmath>
#ifdef _MSC_VER
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#endif
using std::string;
using std::wstring;
using std::vector;
namespace G = Gdiplus;
struct Record {
    string ip, time, type, status;   // time = "YYYY-MM-DD HH:MM"
};
vector<Record> records;
std::queue<Record> pending;
std::stack<string> alerts;
std::unordered_map<string, int> failCount;
struct Node {
    string ip;
    Node *left, *right;
    Node(const string& s) : ip(s), left(NULL), right(NULL) {}
};
Node* root = NULL;
void insertBST(const string& ip) {
    Node** p = &root;
    while (*p) {
        if (ip < (*p)->ip) p = &(*p)->left;
        else if (ip > (*p)->ip) p = &(*p)->right;
        else return;
    }
    *p = new Node(ip);
}
bool searchBST(const string& ip) {
    Node* p = root;
    while (p) {
        if (p->ip == ip) return true;
        p = ip < p->ip ? p->left : p->right;
    }
    return false;
}
Node* deleteBST(Node* p, const string& ip) {
    if (!p) return NULL;
    if (ip < p->ip) p->left = deleteBST(p->left, ip);
    else if (ip > p->ip) p->right = deleteBST(p->right, ip);
    else {
        if (!p->left)  { Node* t = p->right; delete p; return t; }
        if (!p->right) { Node* t = p->left;  delete p; return t; }
        Node* m = p->right;
        while (m->left) m = m->left;
        p->ip = m->ip;
        p->right = deleteBST(p->right, p->ip);
    }
    return p;
}
void inorder(Node* p, vector<string>& out) {
    if (!p) return;
    inorder(p->left, out);
    out.push_back(p->ip);
    inorder(p->right, out);
}
vector<string> blacklist() {
    vector<string> v;
    inorder(root, v);
    return v;
}
int treeHeight(Node* p) {
    return p ? 1 + max(treeHeight(p->left), treeHeight(p->right)) : 0;
}
void mergeRec(vector<Record>& a, int l, int m, int r) {
    vector<Record> t;
    int i = l, j = m + 1;
    while (i <= m && j <= r) t.push_back(a[j].ip < a[i].ip ? a[j++] : a[i++]);
    while (i <= m) t.push_back(a[i++]);
    while (j <= r) t.push_back(a[j++]);
    for (size_t k = 0; k < t.size(); k++) a[l + k] = t[k];
}
void mergeSort(vector<Record>& a, int l, int r) {
    if (l >= r) return;
    int m = (l + r) / 2;
    mergeSort(a, l, m);
    mergeSort(a, m + 1, r);
    mergeRec(a, l, m, r);
}
void rebuildHash() {
    failCount.clear();
    for (size_t i = 0; i < records.size(); i++)
        if (records[i].status == "Failed") failCount[records[i].ip]++;
}
int failsOf(const string& ip) {
    std::unordered_map<string, int>::iterator it = failCount.find(ip);
    return it == failCount.end() ? 0 : it->second;
}
bool validIP(const string& s) {
    if (s.empty() || s[s.size() - 1] == '.') return false;
    std::stringstream ss(s);
    string p;
    int count = 0;
    while (std::getline(ss, p, '.')) {
        if (p.empty() || p.size() > 3) return false;
        for (size_t i = 0; i < p.size(); i++)
            if (p[i] < '0' || p[i] > '9') return false;
        if (atoi(p.c_str()) > 255) return false;
        count++;
    }
    return count == 4;
}
bool isInternal(const string& ip) {
    if (ip.compare(0, 3, "10.") == 0 || ip.compare(0, 4, "127.") == 0 ||
        ip.compare(0, 8, "192.168.") == 0) return true;
    if (ip.compare(0, 4, "172.") == 0) {
        int second = atoi(ip.c_str() + 4);
        return second >= 16 && second <= 31;
    }
    return false;
}
string stamp(time_t t) {
    char b[32];
    strftime(b, sizeof(b), "%Y-%m-%d %H:%M", localtime(&t));
    return b;
}
time_t parseTime(const string& s) {
    if (s.size() != 16 || s[4] != '-' || s[7] != '-' || s[10] != ' ' || s[13] != ':')
        return (time_t)-1;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 7 || i == 10 || i == 13) continue;
        if (s[i] < '0' || s[i] > '9') return (time_t)-1;
    }
    struct tm t = {};
    t.tm_year = atoi(s.substr(0, 4).c_str()) - 1900;
    t.tm_mon  = atoi(s.substr(5, 2).c_str()) - 1;
    t.tm_mday = atoi(s.substr(8, 2).c_str());
    t.tm_hour = atoi(s.substr(11, 2).c_str());
    t.tm_min  = atoi(s.substr(14, 2).c_str());
    t.tm_isdst = -1;
    if (t.tm_year < 100 || t.tm_mon < 0 || t.tm_mon > 11 || t.tm_mday < 1 ||
        t.tm_mday > 31 || t.tm_hour > 23 || t.tm_min > 59) return (time_t)-1;
    int day = t.tm_mday;
    time_t r = mktime(&t);
    if (r == (time_t)-1 || t.tm_mday != day) return (time_t)-1;   // e.g. 31 Feb
    return r;
}
int ageDays(const Record& r) {
    time_t t = parseTime(r.time);
    if (t == (time_t)-1) return 100000;
    return (int)(difftime(time(NULL), t) / 86400.0);
}
void saveData() {
    std::ofstream f("records.txt");
    for (size_t i = 0; i < records.size(); i++)
        f << records[i].ip << "|" << records[i].time << "|"
          << records[i].type << "|" << records[i].status << "\n";
    std::ofstream b("blacklist.txt");
    vector<string> v = blacklist();
    for (size_t i = 0; i < v.size(); i++) b << v[i] << "\n";
    std::ofstream a("alerts.txt");
    std::stack<string> temp = alerts;
    vector<string> av;
    while (!temp.empty()) { av.push_back(temp.top()); temp.pop(); }
    for (int i = (int)av.size() - 1; i >= 0; i--) a << av[i] << "\n";
}
void loadData() {
    std::ifstream f("records.txt");
    string line;
    while (std::getline(f, line)) {
        std::stringstream ss(line);
        Record r;
        if (std::getline(ss, r.ip, '|') && std::getline(ss, r.time, '|') &&
            std::getline(ss, r.type, '|') && std::getline(ss, r.status))
            records.push_back(r);
    }
    rebuildHash();
    std::ifstream b("blacklist.txt");
    while (std::getline(b, line))
        if (!line.empty()) insertBST(line);
    std::ifstream a("alerts.txt");
    while (std::getline(a, line))
        if (!line.empty()) alerts.push(line);   // file is oldest first
}
void autoBlock(const string& ip) {
    if (failsOf(ip) >= 5 && !searchBST(ip)) {
        insertBST(ip);
        alerts.push(stamp(time(NULL)) + "  Auto-blocked (5+ failed attempts): " + ip);
    }
}
//gui
enum Page { DASH, MONITOR, INCIDENTS, ASSETS, NETWORK, OPENQ, ACCESS, ENDPOINT, PROTECT };
HWND win, ipEdit, timeEdit;
HFONT editFont = NULL;
HBRUSH editBrush;
WNDPROC oldEditProc;
int page = DASH;
int tab = 0;                 // dashboard tabs
int period = 0;              // 0 daily, 1 monthly, 2 yearly
int rangeFilter = 0;         // 0 all, 1 last 7 days, 2 last 30 days
int typeSel = 0;             // 0 Login, 1 File Access, 2 Other
int statusSel = 0;           // 0 Success, 1 Failed
int selected = -1;           // selected record index
int scrollPos = 0;
string searchIP;             // active search filter
string message = "System ready";
float S = 1.0f;              // screen scale
float W = 1440, H = 900;     // logical canvas size
float mouseX = -1, mouseY = -1;
struct Hit { G::RectF r; std::function<void()> fn; };
vector<Hit> hits;
const char* TYPES[3] = { "Login", "File Access", "Other" };
G::Color rgb(int r, int g, int b, int a = 255) { return G::Color(a, r, g, b); }
const G::Color INK    = rgb(31, 36, 48);
const G::Color GREY   = rgb(115, 122, 138);
const G::Color LIGHT  = rgb(160, 166, 180);
const G::Color LINE   = rgb(232, 234, 239);
const G::Color SOFT   = rgb(247, 248, 250);
const G::Color WHITE  = rgb(255, 255, 255);
const G::Color BLUE   = rgb(74, 163, 240);
const G::Color ORANGE = rgb(245, 146, 48);
const G::Color GREEN  = rgb(34, 165, 85);
const G::Color RED    = rgb(228, 72, 62);
const G::Color YELLOW = rgb(250, 196, 60);
const G::Color NAVY   = rgb(28, 30, 84);
const G::Color INDIGO = rgb(72, 82, 170);
const G::Color PERI   = rgb(116, 140, 245);
wstring wide(const string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    wstring r(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &r[0], n);
    return r;
}
string num(int v) { std::stringstream s; s << v; return s.str(); }
void roundPath(G::GraphicsPath& p, float x, float y, float w, float h, float r) {
    float d = r * 2;
    p.AddArc(x, y, d, d, 180, 90);
    p.AddArc(x + w - d, y, d, d, 270, 90);
    p.AddArc(x + w - d, y + h - d, d, d, 0, 90);
    p.AddArc(x, y + h - d, d, d, 90, 90);
    p.CloseFigure();
}
void box(G::Graphics& g, float x, float y, float w, float h, float r,
         G::Color fill, G::Color border = rgb(0, 0, 0, 0)) {
    G::GraphicsPath p;
    roundPath(p, x, y, w, h, r);
    G::SolidBrush b(fill);
    g.FillPath(&b, &p);
    if (border.GetA()) { G::Pen pen(border, 1); g.DrawPath(&pen, &p); }
}
void text(G::Graphics& g, const string& s, float x, float y, float size,
          G::Color c, bool bold = false, int align = 0) {
    G::Font f(L"Segoe UI", size, bold ? G::FontStyleBold : G::FontStyleRegular, G::UnitPixel);
    G::SolidBrush b(c);
    G::StringFormat fmt(G::StringFormat::GenericTypographic());
    fmt.SetFormatFlags(fmt.GetFormatFlags() | G::StringFormatFlagsMeasureTrailingSpaces |
                       G::StringFormatFlagsNoWrap);
    fmt.SetAlignment(align == 1 ? G::StringAlignmentCenter :
                     align == 2 ? G::StringAlignmentFar : G::StringAlignmentNear);
    wstring w = wide(s);
    g.DrawString(w.c_str(), -1, &f, G::PointF(x, y), &fmt, &b);
}
void line(G::Graphics& g, float x1, float y1, float x2, float y2,
          G::Color c, float width = 1) {
    G::Pen p(c, width);
    g.DrawLine(&p, x1, y1, x2, y2);
}
void hit(float x, float y, float w, float h, std::function<void()> fn) {
    Hit k = { G::RectF(x, y, w, h), fn };
    hits.push_back(k);
}
bool hover(float x, float y, float w, float h) {
    return mouseX >= x && mouseX < x + w && mouseY >= y && mouseY < y + h;
}
void button(G::Graphics& g, const string& label, float x, float y, float w,
            std::function<void()> fn, int style = 0) {   // 0 white, 1 blue, 2 red
    bool h = hover(x, y, w, 36);
    G::Color bg = style == 1 ? (h ? rgb(45, 135, 215) : BLUE)
                : style == 2 ? (h ? rgb(253, 232, 230) : WHITE)
                             : (h ? SOFT : WHITE);
    G::Color fg = style == 1 ? WHITE : style == 2 ? RED : INK;
    box(g, x, y, w, 36, 8, bg, style == 1 ? bg : LINE);
    text(g, label, x + w / 2, y + 9, 13, fg, true, 1);
    hit(x, y, w, 36, fn);
}

// segmented control like "Daily | Monthly | Yearly"
void segmented(G::Graphics& g, const char* const* names, int n, float x, float y,
               float each, int& value) {
    box(g, x, y, each * n + 6, 36, 8, SOFT, LINE);
    for (int i = 0; i < n; i++) {
        float xx = x + 3 + i * each;
        if (value == i) box(g, xx, y + 3, each, 30, 6, WHITE, LINE);
        text(g, names[i], xx + each / 2, y + 9, 13, value == i ? INK : LIGHT, false, 1);
        int* v = &value;
        hit(xx, y, each, 36, [v, i]() { *v = i; scrollPos = 0; });
    }
}
void card(G::Graphics& g, float x, float y, float w, float h) {
    box(g, x, y, w, h, 12, WHITE, LINE);
}
void pill(G::Graphics& g, const string& s, float right, float y, G::Color c) {
    float w = 20 + s.size() * 6.6f;
    box(g, right - w, y, w, 24, 12, rgb(c.GetR(), c.GetG(), c.GetB(), 18), c);
    text(g, s, right - w / 2, y + 4, 12, c, false, 1);
}
//icons
void icon(G::Graphics& g, int kind, float x, float y, G::Color c) {
    G::Pen p(c, 1.6f);
    p.SetLineJoin(G::LineJoinRound);
    switch (kind) {
    case 0: { G::PointF h[] = { {x, y + 7}, {x + 8, y}, {x + 16, y + 7}, {x + 16, y + 16},
              {x, y + 16} }; g.DrawPolygon(&p, h, 5); line(g, x + 6, y + 12, x + 10, y + 12, c, 1.6f); } break;
    case 1: g.DrawRectangle(&p, x, y + 1, 16.f, 11.f); line(g, x + 4, y + 16, x + 12, y + 16, c, 1.6f); break;
    case 2: { G::PointF s[] = { {x + 8, y}, {x + 15, y + 3}, {x + 14, y + 11}, {x + 8, y + 16},
              {x + 2, y + 11}, {x + 1, y + 3} }; g.DrawPolygon(&p, s, 6); } break;
    case 3: g.DrawRectangle(&p, x + 1, y + 3, 14.f, 12.f); line(g, x + 1, y + 7, x + 15, y + 7, c, 1.6f); break;
    case 4: g.DrawEllipse(&p, x + 1, y + 1, 14.f, 14.f); g.DrawEllipse(&p, x + 5, y + 5, 6.f, 6.f); break;
    case 5: g.DrawRectangle(&p, x + 2, y + 2, 12.f, 14.f); g.DrawArc(&p, x + 5, y + 2, 6.f, 7.f, 0, 180); break;
    case 6: g.DrawArc(&p, x, y + 1, 16.f, 14.f, 180, 180); line(g, x, y + 8, x + 16, y + 8, c, 1.6f);
            line(g, x + 8, y + 8, x + 8, y + 16, c, 1.6f); break;
    case 7: g.DrawRectangle(&p, x, y + 2, 16.f, 12.f); line(g, x + 4, y + 8, x + 12, y + 8, c, 1.6f); break;
    case 8: g.DrawRectangle(&p, x, y + 2, 16.f, 5.f); g.DrawRectangle(&p, x, y + 9, 16.f, 5.f); break;
    }
}
//stats
bool inRange(const Record& r) {
    if (rangeFilter == 0) return true;
    return ageDays(r) < (rangeFilter == 1 ? 7 : 30);
}
struct Stats {
    int total, success, failed, critical, high, threats, score;
};
int severity(const string& ip) {           // 3 critical, 2 high, 1 medium, 0 none
    int f = failsOf(ip);
    return f >= 5 ? 3 : f >= 3 ? 2 : f >= 1 ? 1 : 0;
}
int scoreFor(int minAge) {                 // score using records older than minAge days
    int total = 0, failed = 0;
    std::unordered_map<string, int> m;
    for (size_t i = 0; i < records.size(); i++) {
        if (ageDays(records[i]) < minAge) continue;
        total++;
        if (records[i].status == "Failed") { failed++; m[records[i].ip]++; }
    }
    if (!total) return 100;
    int crit = 0;
    for (std::unordered_map<string, int>::iterator it = m.begin(); it != m.end(); ++it)
        if (it->second >= 5) crit++;
    return max(0, 100 - failed * 60 / total - min(40, crit * 8));
}
Stats stats() {
    Stats s = { 0, 0, 0, 0, 0, 0, 0 };
    std::set<string> bad;
    for (size_t i = 0; i < records.size(); i++) {
        if (!inRange(records[i])) continue;
        s.total++;
        if (records[i].status == "Failed") { s.failed++; bad.insert(records[i].ip); }
        else s.success++;
    }
    for (std::set<string>::iterator it = bad.begin(); it != bad.end(); ++it) {
        if (severity(*it) == 3) s.critical++;
        if (severity(*it) == 2) s.high++;
    }
    s.threats = (int)bad.size();
    s.score = scoreFor(0);
    return s;
}
string editText(HWND h) {
    wchar_t b[128] = {};
    GetWindowTextW(h, b, 128);
    char out[512] = {};
    WideCharToMultiByte(CP_UTF8, 0, b, -1, out, 511, NULL, NULL);
    string s = out;
    size_t a = s.find_first_not_of(" \t"), z = s.find_last_not_of(" \t");
    return a == string::npos ? "" : s.substr(a, z - a + 1);
}
void setEdit(HWND h, const string& s) { SetWindowTextW(h, wide(s).c_str()); }
// reads form; empty time = now
bool readForm(Record& r) {
    r.ip = editText(ipEdit);
    r.time = editText(timeEdit);
    r.type = TYPES[typeSel];
    r.status = statusSel ? "Failed" : "Success";
    if (!validIP(r.ip)) { message = "Invalid IP address. Example: 192.168.1.10"; return false; }
    if (r.time.empty()) r.time = stamp(time(NULL));
    if (parseTime(r.time) == (time_t)-1) {
        message = "Time must be YYYY-MM-DD HH:MM (or leave it empty for now)";
        return false;
    }
    return true;
}
void addRecord() {
    Record r;
    if (!readForm(r)) return;
    records.push_back(r);
    pending.push(r);
    message = "Activity recorded for " + r.ip;
    if (searchBST(r.ip)) {
        alerts.push(r.time + "  Activity from blacklisted IP: " + r.ip);
        message += "  (WARNING: this IP is blacklisted)";
    }
    rebuildHash();
    autoBlock(r.ip);
    selected = -1;
    searchIP.clear();
    setEdit(timeEdit, "");
    saveData();
}
void updateRecord() {
    if (selected < 0 || selected >= (int)records.size()) {
        message = "First click a row in the table, then press Update";
        return;
    }
    Record r;
    if (!readForm(r)) return;
    records[selected] = r;
    rebuildHash();
    autoBlock(r.ip);
    saveData();
    message = "Record updated";
}
void deleteRecord() {
    if (selected >= 0 && selected < (int)records.size()) {
        records.erase(records.begin() + selected);
        message = "Selected record deleted";
    } else {
        string ip = editText(ipEdit);
        vector<Record> keep;
        for (size_t i = 0; i < records.size(); i++)
            if (records[i].ip != ip) keep.push_back(records[i]);
        int removed = (int)(records.size() - keep.size());
        if (!removed) { message = "Record not found (click a row or type its IP)"; return; }
        if (MessageBoxW(win, wide("Delete all " + num(removed) + " records of " + ip + "?").c_str(),
                        L"Confirm", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
        records.swap(keep);
        message = num(removed) + " records deleted";
    }
    selected = -1;
    rebuildHash();
    saveData();
}
void searchRecords() {
    string ip = editText(ipEdit);
    if (!validIP(ip)) { message = "Enter a valid IP address to search"; return; }
    searchIP = ip;
    selected = -1;
    scrollPos = 0;
    int n = 0;
    for (size_t i = 0; i < records.size(); i++) if (records[i].ip == ip) n++;
    message = ip + ": " + num(n) + " records, " + num(failsOf(ip)) + " failed, " +
              (searchBST(ip) ? "BLACKLISTED" : "not blacklisted");
}
void sortRecords() {
    if (!records.empty()) mergeSort(records, 0, (int)records.size() - 1);
    selected = -1;
    saveData();
    message = "Records sorted by IP using Merge Sort";
}
void processQueue() {
    int n = (int)pending.size();
    while (!pending.empty()) pending.pop();
    message = "Queue processed: " + num(n) + " activities";
}
void blockIP() {
    string ip = editText(ipEdit);
    if (!validIP(ip)) message = "Enter a valid IP address to block";
    else if (searchBST(ip)) message = "IP is already blacklisted";
    else {
        insertBST(ip);
        alerts.push(stamp(time(NULL)) + "  Manually blocked IP: " + ip);
        saveData();
        message = ip + " added to blacklist";
    }
}
void unblockIP(const string& ip) {
    if (!searchBST(ip)) { message = "IP not found in blacklist"; return; }
    root = deleteBST(root, ip);
    saveData();
    message = ip + " unblocked";
}
void loadSample() {
    if (MessageBoxW(win, L"Add made-up sample records for a demo?", L"Sample data",
                    MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    const char* ips[] = { "192.168.1.10", "192.168.1.22", "10.0.0.5", "203.0.113.45",
                          "198.51.100.7", "172.16.4.9", "203.0.113.99" };
    time_t now = time(NULL);
    srand(7);
    for (int i = 0; i < 90; i++) {
        int daysBack = i < 60 ? rand() % 7 : 7 + rand() % 60;
        Record r;
        r.ip = ips[rand() % 7];
        r.time = stamp(now - daysBack * 86400 - rand() % 80000);
        r.type = TYPES[rand() % 3];
        r.status = rand() % 100 < 30 ? "Failed" : "Success";
        records.push_back(r);
        if (i % 12 == 0) pending.push(r);
    }
    rebuildHash();
    for (int i = 0; i < 7; i++) autoBlock(ips[i]);
    saveData();
    message = "Sample data added";
}
void clearAll() {
    if (MessageBoxW(win, L"Delete ALL records, alerts and blacklist?", L"Confirm",
                    MB_YESNO | MB_ICONWARNING) != IDYES) return;
    records.clear();
    failCount.clear();
    while (!pending.empty()) pending.pop();
    while (!alerts.empty()) alerts.pop();
    while (root) root = deleteBST(root, root->ip);
    selected = -1;
    searchIP.clear();
    saveData();
    message = "All data cleared";
}
void goPage(int p) {
    page = p;
    scrollPos = 0;
    selected = -1;
    searchIP.clear();
}
void drawSidebar(G::Graphics& g) {
    G::SolidBrush white(WHITE);
    g.FillRectangle(&white, 0.f, 0.f, 260.f, H);
    line(g, 260, 0, 260, H, LINE);
    // logo: shield with a node
    box(g, 22, 24, 40, 40, 10, rgb(233, 243, 254));
    icon(g, 2, 34, 36, BLUE);
    text(g, "NetGuard", 72, 25, 17, INK, true);
    text(g, "Cyber Security", 72, 47, 12, GREY);
    box(g, 208, 29, 32, 32, 8, WHITE, LINE);
    line(g, 219, 43, 224, 48, INK, 1.6f);
    line(g, 224, 48, 229, 43, INK, 1.6f);
    hit(208, 29, 32, 32, []() {
        MessageBoxW(win, L"Network Intrusion Detection Simulator\nDSA Lab Project (C++)",
                    L"About", MB_OK);
    });
    line(g, 22, 84, 240, 84, LINE);

    struct Item { const char* name; int page, ico; float y; };
    static const Item items[] = {
        { "Dashboard", DASH, 0, 132 },
        { "Threat Monitoring", MONITOR, 1, 220 }, { "Security Incidents", INCIDENTS, 2, 260 },
        { "Asset Inventory", ASSETS, 3, 300 },    { "Network Security", NETWORK, 4, 340 },
        { "Open Management", OPENQ, 5, 380 },
        { "Access Management", ACCESS, 6, 462 },  { "Endpoint Security", ENDPOINT, 7, 502 },
        { "Data Protection", PROTECT, 8, 542 }
    };
    text(g, "Main Menu", 22, 102, 12, LIGHT);
    text(g, "Security Management", 22, 432, 12, LIGHT);

    for (int i = 0; i < 9; i++) {
        const Item& it = items[i];
        bool on = page == it.page;
        if (on) box(g, 16, it.y - 9, 228, 38, 8, SOFT, LINE);
        else if (hover(16, it.y - 9, 228, 38)) box(g, 16, it.y - 9, 228, 38, 8, SOFT);
        icon(g, it.ico, 30, it.y + 1, on ? INK : GREY);
        text(g, it.name, 56, it.y, 14, on ? INK : GREY);
        if (on) {
            line(g, 225, it.y + 5, 229, it.y + 10, INK, 1.6f);
            line(g, 229, it.y + 10, 225, it.y + 15, INK, 1.6f);
        }
        int p = it.page;
        hit(16, it.y - 9, 228, 38, [p]() { goPage(p); });
    }
    // tree line + sub item
    line(g, 38, 162, 38, 180, LINE, 1.5f);
    line(g, 38, 180, 50, 180, LINE, 1.5f);
    text(g, "Safety Score", 58, 171, 14, page == DASH ? INK : GREY);
    hit(16, 165, 228, 32, []() { goPage(DASH); tab = 0; });

    text(g, "DSA Lab Project | C++", 22, H - 34, 11, LIGHT);
}
//charts
void trendChart(G::Graphics& g, float x, float y, float w, float h) {
    card(g, x, y, w, h);
    text(g, "Threat Detection Trend", x + 18, y + 18, 18, INK, true);
    static const char* P[3] = { "Daily", "Monthly", "Yearly" };
    segmented(g, P, 3, x + w - 18 - 222, y + 12, 72, period);
    // buckets of failed activity
    int n = period == 0 ? 7 : period == 1 ? 12 : 5;
    vector<int> in(n, 0), out(n, 0);
    vector<string> label(n), full(n);
    time_t now = time(NULL);
    struct tm today = *localtime(&now);
    static const char* MON[12] = { "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec" };
    static const char* DAY[7] = { "Sun","Mon","Tue","Wed","Thu","Fri","Sat" };
    vector<string> key(n);
    for (int i = 0; i < n; i++) {
        int back = n - 1 - i;
        struct tm t = today;
        t.tm_hour = 12; t.tm_isdst = -1;
        if (period == 0) t.tm_mday -= back;
        else if (period == 1) { t.tm_mday = 1; t.tm_mon -= back; }
        else { t.tm_mday = 1; t.tm_mon = 0; t.tm_year -= back; }
        mktime(&t);
        string s = stamp(mktime(&t));
        key[i] = s.substr(0, period == 0 ? 10 : period == 1 ? 7 : 4);
        if (period == 0) { label[i] = DAY[t.tm_wday]; full[i] = num(t.tm_mday) + " " + MON[t.tm_mon]; }
        else if (period == 1) { label[i] = MON[t.tm_mon]; full[i] = label[i] + " " + num(t.tm_year + 1900); }
        else { label[i] = full[i] = num(t.tm_year + 1900); }
    }
    for (size_t r = 0; r < records.size(); r++) {
        if (records[r].status != "Failed") continue;
        for (int i = 0; i < n; i++)
            if (records[r].time.compare(0, key[i].size(), key[i]) == 0) {
                if (isInternal(records[r].ip)) in[i]++; else out[i]++;
            }
    }
    int top = 5;
    for (int i = 0; i < n; i++) top = max(top, max(in[i], out[i]));
    top = (top + 4) / 5 * 5;

    float L = x + 52, R = x + w - 24, T = y + 68, B = y + h - 40;
    G::Pen grid(LINE, 1);
    grid.SetDashStyle(G::DashStyleDash);
    for (int i = 0; i <= 5; i++) {
        float yy = B - (B - T) * i / 5;
        g.DrawLine(&grid, L, yy, R, yy);
        text(g, num(top * i / 5), x + 34, yy - 8, 11, GREY, false, 2);
    }
    vector<G::PointF> a(n), b(n);
    for (int i = 0; i < n; i++) {
        float xx = L + 12 + (R - L - 24) * i / (n - 1);
        a[i] = G::PointF(xx, B - (B - T) * in[i] / top);
        b[i] = G::PointF(xx, B - (B - T) * out[i] / top);
        text(g, label[i], xx, B + 12, 11, GREY, false, 1);
    }
    vector<G::PointF> area = a;
    area.push_back(G::PointF(a[n - 1].X, B));
    area.push_back(G::PointF(a[0].X, B));
    G::LinearGradientBrush grad(G::PointF(0, T - 1), G::PointF(0, B + 1),
                                rgb(74, 163, 240, 80), rgb(74, 163, 240, 5));
    g.FillPolygon(&grad, &area[0], (int)area.size());
    G::Pen pb(BLUE, 2), po(ORANGE, 2);
    g.DrawLines(&pb, &a[0], n);
    g.DrawLines(&po, &b[0], n);

    text(g, "Internal", x + 270, y + 23, 12, BLUE, true);
    text(g, "External", x + 340, y + 23, 12, ORANGE, true);

    if (hover(L, T - 10, R - L, B - T + 20)) {
        int best = 0;
        for (int i = 1; i < n; i++)
            if (fabs(a[i].X - mouseX) < fabs(a[best].X - mouseX)) best = i;
        float xx = a[best].X;
        g.DrawLine(&grid, xx, T, xx, B);
        G::SolidBrush bb(BLUE), ob(ORANGE);
        g.FillEllipse(&bb, xx - 4, a[best].Y - 4, 8.f, 8.f);
        g.FillEllipse(&ob, xx - 4, b[best].Y - 4, 8.f, 8.f);
        float tx = xx + 14 + 170 > R ? xx - 184 : xx + 14;
        box(g, tx, T + 6, 170, 82, 8, WHITE, LINE);
        text(g, full[best], tx + 12, T + 14, 13, INK, true);
        text(g, "Internal Threats", tx + 12, T + 40, 12, GREY);
        text(g, num(in[best]), tx + 158, T + 40, 12, BLUE, true, 2);
        text(g, "External Threats", tx + 12, T + 62, 12, GREY);
        text(g, num(out[best]), tx + 158, T + 62, 12, ORANGE, true, 2);
    }
}

void heatmap(G::Graphics& g, float x, float y, float w, float h) {
    card(g, x, y, w, h);
    text(g, "Security Events", x + 18, y + 18, 18, INK, true);
    text(g, "By weekday and hour", x + 18, y + 44, 12, GREY);
    int c[6][7] = {};
    int top = 1;
    for (size_t i = 0; i < records.size(); i++) {
        time_t t = parseTime(records[i].time);
        if (t == (time_t)-1 || !inRange(records[i])) continue;
        struct tm m = *localtime(&t);
        int row = m.tm_hour / 4, col = (m.tm_wday + 6) % 7;
        top = max(top, ++c[row][col]);
    }
    static const char* D[7] = { "Mon","Tue","Wed","Thu","Fri","Sat","Sun" };
    float cw = (w - 70) / 7, ch = (h - 110) / 6;
    for (int r = 0; r < 6; r++) {
        text(g, num(r * 4) + "h", x + 40, y + 70 + r * ch + ch / 2 - 9, 11, LIGHT, false, 2);
        for (int k = 0; k < 7; k++) {
            float xx = x + 48 + k * cw, yy = y + 70 + r * ch;
            G::Color col = c[r][k] ? rgb(72, 82, 170, 45 + 210 * c[r][k] / top) : SOFT;
            box(g, xx, yy, cw - 5, ch - 5, 5, col, LINE);
            if (hover(xx, yy, cw - 5, ch - 5))
                text(g, num(c[r][k]) + " events", x + w - 18, y + 22, 12, INDIGO, true, 2);
        }
    }
    for (int k = 0; k < 7; k++)
        text(g, D[k], x + 48 + k * cw + (cw - 5) / 2, y + h - 30, 11, GREY, false, 1);
}

void donut(G::Graphics& g, float cx, float cy, float r, const int* v,
           const G::Color* c, int n, const string& big, const string& small) {
    int total = 0;
    for (int i = 0; i < n; i++) total += v[i];
    G::Pen empty(LINE, 14);
    g.DrawEllipse(&empty, cx - r, cy - r, r * 2, r * 2);
    float start = -90;
    for (int i = 0; i < n && total; i++) {
        if (!v[i]) continue;
        float sweep = 360.f * v[i] / total;
        G::Pen p(c[i], 14);
        g.DrawArc(&p, cx - r, cy - r, r * 2, r * 2, start, max(1.f, sweep - 2));
        start += sweep;
    }
    text(g, big, cx, cy - 18, 20, INK, true, 1);
    text(g, small, cx, cy + 8, 11, GREY, false, 1);
}

void legend(G::Graphics& g, float x, float y, const char* const* names,
            const int* v, const G::Color* c, int n, float w) {
    for (int i = 0; i < n; i++) {
        float yy = y + i * 30;
        G::SolidBrush b(c[i]);
        g.FillRectangle(&b, x, yy + 4, 10.f, 10.f);
        text(g, names[i], x + 18, yy, 13, GREY);
        text(g, num(v[i]), x + w, yy, 13, INK, false, 2);
    }
}

void overview(G::Graphics& g, float x, float y, float w, float h) {
    float leftW = w * 0.62f;
    card(g, x, y, leftW, h);
    Stats s = stats();
    text(g, "Overview  -  Active (" + num(s.total) + ")", x + 18, y + 16, 18, INK, true);

    int sev[4] = {}, typ[3] = {};          // Critical, High, Medium, Safe
    int open[4] = {}, done[4] = {};        // age buckets
    for (size_t i = 0; i < records.size(); i++) {
        const Record& r = records[i];
        if (!inRange(r)) continue;
        sev[r.status == "Failed" ? 3 - severity(r.ip) : 3]++;
        typ[r.type == "Login" ? 0 : r.type == "File Access" ? 1 : 2]++;
        int a = ageDays(r);
        int k = a > 31 ? 0 : a >= 15 ? 1 : a >= 8 ? 2 : 3;
        if (r.status == "Failed") open[k]++; else done[k]++;
    }
    static const char* SN[4] = { "Critical", "High", "Medium", "Safe" };
    G::Color sc[4] = { RED, ORANGE, YELLOW, PERI };
    static const char* TN[3] = { "Login", "File Access", "Other" };
    G::Color tc[3] = { NAVY, INDIGO, PERI };

    float half = leftW / 2, cy = y + h / 2 + 24;
    text(g, "By Severity", x + 90, y + 50, 13, GREY, false, 1);
    text(g, "By Type", x + half + 90, y + 50, 13, GREY, false, 1);
    float rad = min(62.f, h / 2 - 50);
    donut(g, x + 90, cy, rad, sev, sc, 4, num(sev[0]), "Critical");
    donut(g, x + half + 90, cy, rad, typ, tc, 3, num(typ[0]), "Login");
    legend(g, x + 180, cy - 58, SN, sev, sc, 4, half - 200);
    legend(g, x + half + 180, cy - 44, TN, typ, tc, 3, half - 200);
    line(g, x + half, y + 56, x + half, y + h - 20, LINE);

    float ax = x + leftW + 16, aw = w - leftW - 16;
    card(g, ax, y, aw, h);
    text(g, "By Age", ax + 18, y + 16, 18, INK, true);
    G::SolidBrush ib(INDIGO), pb(PERI);
    g.FillRectangle(&ib, ax + aw - 170, y + 23, 9.f, 9.f);
    text(g, "Failed", ax + aw - 156, y + 19, 12, GREY);
    g.FillRectangle(&pb, ax + aw - 90, y + 23, 9.f, 9.f);
    text(g, "Success", ax + aw - 76, y + 19, 12, GREY);

    int top = 4;
    for (int i = 0; i < 4; i++) top = max(top, open[i] + done[i]);
    top = (top + 3) / 4 * 4;
    float B = y + h - 36, T = y + 62;
    for (int i = 0; i <= 4; i++) {
        float yy = B - (B - T) * i / 4;
        line(g, ax + 44, yy, ax + aw - 18, yy, LINE);
        text(g, num(top * i / 4), ax + 34, yy - 8, 11, LIGHT, false, 2);
    }
    static const char* AG[4] = { "31d <", "15-31 d", "8-14 d", "0-7 d" };
    float step = (aw - 62) / 4;
    for (int i = 0; i < 4; i++) {
        float xx = ax + 44 + step * i + step / 2 - 17;
        float ho = (B - T) * open[i] / top, hd = (B - T) * done[i] / top;
        g.FillRectangle(&ib, xx, B - ho, 34.f, ho);
        g.FillRectangle(&pb, xx, B - ho - hd, 34.f, hd);
        text(g, AG[i], xx + 17, B + 10, 11, i == 0 ? RED : GREY, false, 1);
    }
}

/* =====================================================================
   9. TABLES
   ===================================================================== */
typedef vector<string> Row;

// generic scrollable table; onClick gets the row number
void table(G::Graphics& g, float x, float y, float w, float h, const Row& head,
           const vector<Row>& rows, std::function<void(int)> onClick, int marked = -1) {
    card(g, x, y, w, h);
    box(g, x + 8, y + 8, w - 16, 34, 6, SOFT);
    float cw = (w - 32) / head.size();
    for (size_t c = 0; c < head.size(); c++)
        text(g, head[c], x + 20 + c * cw, y + 17, 12, GREY, true);

    int visible = max(1, (int)((h - 70) / 34));
    scrollPos = max(0, min(scrollPos, (int)rows.size() - visible));
    for (int i = 0; i < visible && i + scrollPos < (int)rows.size(); i++) {
        int k = i + scrollPos;
        float yy = y + 48 + i * 34;
        if (k == marked) box(g, x + 8, yy, w - 16, 32, 6, rgb(226, 240, 254));
        else if (onClick && hover(x + 8, yy, w - 16, 32)) box(g, x + 8, yy, w - 16, 32, 6, SOFT);
        for (size_t c = 0; c < rows[k].size(); c++) {
            const string& v = rows[k][c];
            G::Color col = (v == "Failed" || v == "Critical" || v == "Blocked") ? RED
                         : (v == "Success" || v == "Safe" || v == "Allowed") ? GREEN
                         : (v == "High" || v == "Medium" || v == "Pending") ? ORANGE : INK;
            text(g, v, x + 20 + c * cw, yy + 7, 13, col);
        }
        line(g, x + 16, yy + 33, x + w - 16, yy + 33, LINE);
        if (onClick) hit(x + 8, yy, w - 16, 33, [onClick, k]() { onClick(k); });
    }
    if (rows.empty()) text(g, "No data yet.", x + w / 2, y + 70, 14, LIGHT, false, 1);
    if ((int)rows.size() > visible)
        text(g, "Scroll with mouse wheel  (" + num(scrollPos + 1) + "-" +
             num(scrollPos + visible) + " of " + num((int)rows.size()) + ")",
             x + w - 18, y + h - 20, 11, LIGHT, false, 2);
}

string sevName(const string& ip) {
    static const char* N[4] = { "Safe", "Medium", "High", "Critical" };
    return N[severity(ip)];
}

// one row per unique IP
vector<Row> assetRows(bool onlyThreats, int minSeverity) {
    std::set<string> ips;
    for (size_t i = 0; i < records.size(); i++) ips.insert(records[i].ip);
    vector<Row> out;
    for (std::set<string>::iterator it = ips.begin(); it != ips.end(); ++it) {
        if (onlyThreats && severity(*it) < minSeverity) continue;
        int total = 0;
        for (size_t i = 0; i < records.size(); i++) if (records[i].ip == *it) total++;
        Row r;
        r.push_back(*it);
        r.push_back(isInternal(*it) ? "Internal" : "External");
        r.push_back(num(total));
        r.push_back(num(failsOf(*it)));
        r.push_back(sevName(*it));
        r.push_back(searchBST(*it) ? "Blocked" : "Allowed");
        out.push_back(r);
    }
    return out;
}

Row headAssets() {
    const char* h[] = { "IP ADDRESS", "ORIGIN", "EVENTS", "FAILED", "SEVERITY", "STATE" };
    return Row(h, h + 6);
}
void statCard(G::Graphics& g, float x, float y, float w, const string& title,
              const string& value, const string& tag, G::Color tagColor,
              const string& footer, int ico, std::function<void()> fn) {
    bool h = hover(x, y, w, 134);
    box(g, x, y, w, 134, 12, h ? SOFT : WHITE, LINE);
    box(g, x + 4, y + 4, w - 8, 90, 10, SOFT, LINE);
    text(g, title, x + 18, y + 20, 14, INK);
    box(g, x + w - 48, y + 14, 32, 32, 8, WHITE, LINE);
    icon(g, ico, x + w - 40, y + 22, INK);
    text(g, value, x + 17, y + 46, 30, INK, true);
    pill(g, tag, x + w - 16, y + 60, tagColor);
    text(g, footer, x + 18, y + 105, 13, INK);
    float ax = x + w - 30, ay = y + 114;
    line(g, ax, ay, ax + 12, ay, INK, 1.6f);
    line(g, ax + 7, ay - 5, ax + 12, ay, INK, 1.6f);
    line(g, ax + 7, ay + 5, ax + 12, ay, INK, 1.6f);
    hit(x, y, w, 134, fn);
}

void dashboardPage(G::Graphics& g) {
    float x = 288, w = W - x - 28;
    static const char* T[4] = { "Safety Score", "Threats", "Critical", "System" };
    segmented(g, T, 4, x, 100, 104, tab);

    static const char* RNG[3] = { "All time", "Last 7 days", "Last 30 days" };
    time_t now = time(NULL);
    char d[32];
    strftime(d, sizeof(d), "%b %d, %Y", localtime(&now));
    button(g, "+ Record Activity", x + w - 160, 100, 160, []() { goPage(MONITOR); }, 1);
    button(g, string(d) + "  |  " + RNG[rangeFilter], x + w - 420, 100, 248,
           []() { rangeFilter = (rangeFilter + 1) % 3; });

    if (tab == 1 || tab == 2) {
        vector<Row> rows = assetRows(true, tab == 1 ? 1 : 3);
        table(g, x, 152, w, H - 196, headAssets(), rows, std::function<void(int)>());
        return;
    }
    if (tab == 3) {
        const char* h[] = { "DATA STRUCTURE", "USED FOR", "CURRENT SIZE" };
        const char* info[5][2] = { { "vector", "Activity records" }, { "queue", "Pending activities" },
            { "stack", "Security alerts (newest first)" }, { "unordered_map", "Failed attempts per IP" },
            { "binary search tree", "Blacklisted IPs" } };
        int size[5] = { (int)records.size(), (int)pending.size(), (int)alerts.size(),
                        (int)failCount.size(), (int)blacklist().size() };
        vector<Row> rows;
        for (int i = 0; i < 5; i++) {
            Row r;
            r.push_back(info[i][0]); r.push_back(info[i][1]); r.push_back(num(size[i]));
            rows.push_back(r);
        }
        table(g, x, 152, w, 260, Row(h, h + 3), rows, std::function<void(int)>());
        text(g, "BST height: " + num(treeHeight(root)), x + 4, 426, 13, GREY);
        return;
    }

    Stats s = stats();
    int diff = s.score - scoreFor(30);
    float cw = (w - 48) / 4;
    statCard(g, x, 152, cw, "Safety Score", num(s.score) + "/100",
             (diff >= 0 ? "+" : "") + num(diff), diff >= 0 ? GREEN : RED,
             num(diff) + " points (last 30 days)", 2, []() { tab = 3; });
    statCard(g, x + (cw + 16), 152, cw, "Active Threats", num(s.threats),
             num(s.critical) + " Critical, " + num(s.high) + " High", RED,
             "Analyze threats", 1, []() { tab = 1; });
    statCard(g, x + 2 * (cw + 16), 152, cw, "Failed Attempts", num(s.failed),
             num(s.total ? s.failed * 100 / s.total : 0) + "% of all", ORANGE,
             "See failed activity", 4, []() { goPage(ACCESS); });
    statCard(g, x + 3 * (cw + 16), 152, cw, "Blacklisted IPs", num((int)blacklist().size()),
             num((int)alerts.size()) + " alerts", INDIGO,
             "See blacklist", 8, []() { goPage(NETWORK); });

    float chartH = (H - 302 - 40) * 0.53f;
    float heatW = min(360.f, w * 0.30f);
    float bottomY = 302 + chartH + 16;
    heatmap(g, x + w - heatW, 302, heatW, chartH);
    overview(g, x, bottomY, w, H - bottomY - 40);
    trendChart(g, x, 302, w - heatW - 16, chartH);      // last: tooltip stays on top
}

void chips(G::Graphics& g, const char* const* names, int n, float x, float y,
           float each, int& value) {
    segmented(g, names, n, x, y, each, value);
}

void formPanel(G::Graphics& g, float x, float y, float w) {
    card(g, x, y, w, 154);
    text(g, "IP ADDRESS", x + 20, y + 14, 11, GREY, true);
    text(g, "TIME (empty = now)", x + 250, y + 14, 11, GREY, true);
    text(g, "ACTIVITY", x + 480, y + 14, 11, GREY, true);
    text(g, "STATUS", x + 800, y + 14, 11, GREY, true);
    box(g, x + 20, y + 34, 214, 38, 8, WHITE, rgb(205, 210, 220));
    box(g, x + 250, y + 34, 214, 38, 8, WHITE, rgb(205, 210, 220));
    chips(g, TYPES, 3, x + 480, y + 35, 100, typeSel);
    static const char* ST[2] = { "Success", "Failed" };
    chips(g, ST, 2, x + 800, y + 35, 90, statusSel);

    float bx = x + 20, by = y + 96;
    button(g, "Add", bx, by, 90, addRecord, 1);                    bx += 100;
    button(g, "Update", bx, by, 90, updateRecord);                 bx += 100;
    button(g, "Delete", bx, by, 90, deleteRecord, 2);              bx += 100;
    button(g, "Search", bx, by, 90, searchRecords);                bx += 100;
    button(g, "Show All", bx, by, 90, []() { searchIP.clear(); selected = -1;
                                              message = "Showing all records"; }); bx += 100;
    button(g, "Sort", bx, by, 80, sortRecords);                    bx += 90;
    button(g, "Process Queue (" + num((int)pending.size()) + ")", bx, by, 160, processQueue); bx += 170;
    button(g, "Block IP", bx, by, 90, blockIP, 2);                 bx += 100;
    button(g, "Unblock", bx, by, 90, []() { unblockIP(editText(ipEdit)); }); bx += 100;
    button(g, "Save", bx, by, 80, []() { saveData(); message = "All data saved"; });
}

void recordsPage(G::Graphics& g) {
    float x = 288, w = W - x - 28;
    formPanel(g, x, 100, w);

    const char* h[] = { "IP ADDRESS", "TIME", "ACTIVITY", "STATUS", "SEVERITY" };
    vector<Row> rows;
    vector<int> index;
    for (size_t i = 0; i < records.size(); i++) {
        const Record& r = records[i];
        if (!searchIP.empty() && r.ip != searchIP) continue;
        if (page == ACCESS && r.type != "Login" && r.status != "Failed") continue;
        Row row;
        row.push_back(r.ip); row.push_back(r.time); row.push_back(r.type);
        row.push_back(r.status); row.push_back(sevName(r.ip));
        rows.push_back(row);
        index.push_back((int)i);
    }
    int marked = -1;
    for (size_t i = 0; i < index.size(); i++) if (index[i] == selected) marked = (int)i;
    table(g, x, 268, w, H - 312, Row(h, h + 5), rows, [index](int k) {
        selected = index[k];
        const Record& r = records[selected];
        setEdit(ipEdit, r.ip);
        setEdit(timeEdit, r.time);
        typeSel = r.type == "Login" ? 0 : r.type == "File Access" ? 1 : 2;
        statusSel = r.status == "Failed" ? 1 : 0;
        message = "Row selected: edit the fields and press Update, or press Delete";
    }, marked);
}

void otherPage(G::Graphics& g) {
    float x = 288, w = W - x - 28;
    std::function<void(int)> none;

    if (page == INCIDENTS) {
        std::stack<string> temp = alerts;
        vector<Row> rows;
        while (!temp.empty()) { rows.push_back(Row(1, temp.top())); temp.pop(); }
        button(g, "Dismiss latest (pop)", x, 100, 180, []() {
            if (!alerts.empty()) { alerts.pop(); saveData(); message = "Latest alert removed"; }
        });
        table(g, x, 152, w, H - 196, Row(1, "SECURITY ALERT (newest first)"), rows, none);
    } else if (page == ASSETS) {
        text(g, "Click a row to open its records.", x, 108, 13, GREY);
        vector<Row> rows = assetRows(false, 0);
        table(g, x, 152, w, H - 196, headAssets(), rows, [rows](int k) {
            string ip = rows[k][0];
            goPage(MONITOR);
            setEdit(ipEdit, ip);
            searchRecords();
        });
    } else if (page == NETWORK) {
        text(g, "Blacklist (BST, in-order). Click a row to unblock it.", x, 108, 13, GREY);
        vector<string> v = blacklist();
        vector<Row> rows;
        for (size_t i = 0; i < v.size(); i++) {
            Row r;
            r.push_back(v[i]); r.push_back(isInternal(v[i]) ? "Internal" : "External");
            r.push_back(num(failsOf(v[i]))); r.push_back("Blocked");
            rows.push_back(r);
        }
        const char* h[] = { "IP ADDRESS", "ORIGIN", "FAILED", "STATE" };
        table(g, x, 152, w, H - 196, Row(h, h + 4), rows, [v](int k) {
            if (MessageBoxW(win, wide("Unblock " + v[k] + "?").c_str(), L"Confirm",
                            MB_YESNO | MB_ICONQUESTION) == IDYES) unblockIP(v[k]);
        });
    } else if (page == OPENQ) {
        button(g, "Process next", x, 100, 130, []() {
            if (pending.empty()) message = "Queue is empty";
            else { message = "Processed: " + pending.front().ip; pending.pop(); }
        }, 1);
        button(g, "Process all", x + 142, 100, 120, processQueue);
        std::queue<Record> temp = pending;
        vector<Row> rows;
        while (!temp.empty()) {
            Record r = temp.front(); temp.pop();
            Row row;
            row.push_back(r.ip); row.push_back(r.time); row.push_back(r.type); row.push_back("Pending");
            rows.push_back(row);
        }
        const char* h[] = { "IP ADDRESS", "TIME", "ACTIVITY", "QUEUE" };
        table(g, x, 152, w, H - 196, Row(h, h + 4), rows, none);
    } else if (page == ENDPOINT) {
        card(g, x, 100, w, 150);
        text(g, "Check an IP (hash table + BST lookup)", x + 20, 116, 16, INK, true);
        box(g, x + 20, 150, 214, 38, 8, WHITE, rgb(205, 210, 220));
        button(g, "Check", x + 250, 151, 100, searchRecords, 1);
        button(g, "Block IP", x + 362, 151, 100, blockIP, 2);
        button(g, "Unblock", x + 474, 151, 100, []() { unblockIP(editText(ipEdit)); });
        string ip = editText(ipEdit);
        if (validIP(ip))
            text(g, ip + "  |  " + (isInternal(ip) ? "Internal" : "External") + "  |  Failed: " +
                 num(failsOf(ip)) + "  |  Severity: " + sevName(ip) + "  |  " +
                 (searchBST(ip) ? "BLOCKED" : "Allowed"), x + 20, 210, 14,
                 searchBST(ip) ? RED : INK, true);
    } else if (page == PROTECT) {
        card(g, x, 100, w, 210);
        text(g, "Data files", x + 20, 118, 16, INK, true);
        text(g, "records.txt, blacklist.txt and alerts.txt are saved next to the program.",
             x + 20, 148, 13, GREY);
        button(g, "Save now", x + 20, 190, 120, []() { saveData(); message = "All data saved"; }, 1);
        button(g, "Load sample data", x + 152, 190, 170, loadSample);
        button(g, "Clear all data", x + 334, 190, 150, clearAll, 2);
        text(g, "Sample data is made up and is only for demonstration.", x + 20, 250, 12, LIGHT);
    }
}
//paint + layout
void placeEdits() {
    float x = 288;
    bool form = page == MONITOR || page == ACCESS;
    bool lookup = page == ENDPOINT;
    float ipY = form ? 143.f : 159.f;
    MoveWindow(ipEdit, (int)((x + 30) * S), (int)(ipY * S), (int)(194 * S), (int)(21 * S), TRUE);
    MoveWindow(timeEdit, (int)((x + 260) * S), (int)(143 * S), (int)(194 * S), (int)(21 * S), TRUE);
    ShowWindow(ipEdit, form || lookup ? SW_SHOW : SW_HIDE);
    ShowWindow(timeEdit, form ? SW_SHOW : SW_HIDE);
}
void render(G::Graphics& g) {
    hits.clear();
    g.Clear(WHITE);
    static const char* TITLE[] = { "Safety Score", "Threat Monitoring", "Security Incidents",
        "Asset Inventory", "Network Security", "Open Management", "Access Management",
        "Endpoint Security", "Data Protection" };
    drawSidebar(g);
    text(g, "Dashboard  /", 288, 22, 14, GREY);
    text(g, TITLE[page], 376, 22, 14, INK, true);
    text(g, TITLE[page], 288, 50, 28, INK);
    box(g, W - 172, 30, 144, 30, 15, rgb(233, 248, 239));
    text(g, "SYSTEM ONLINE", W - 100, 38, 11, GREEN, true, 1);
    if (page == DASH) dashboardPage(g);
    else if (page == MONITOR || page == ACCESS) recordsPage(g);
    else otherPage(g);
    text(g, message, 288, H - 26, 12, GREY);
}
void paint(HDC dc) {
    RECT rc;
    GetClientRect(win, &rc);
    if (rc.right <= 0 || rc.bottom <= 0) return;
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
    HGDIOBJ old = SelectObject(mem, bmp);
    {
        G::Graphics g(mem);
        g.SetSmoothingMode(G::SmoothingModeAntiAlias);
        g.SetTextRenderingHint(G::TextRenderingHintAntiAlias);
        g.ScaleTransform(S, S);
        render(g);
    }
    BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
}

void refresh() {
    placeEdits();
    InvalidateRect(win, NULL, FALSE);
}

void resizeUI() {
    RECT rc;
    GetClientRect(win, &rc);
    if (rc.right <= 0 || rc.bottom <= 0) return;
    S = min(rc.right / 1440.f, rc.bottom / 900.f);    // everything always fits
    W = rc.right / S;
    H = rc.bottom / S;
    HFONT old = editFont;
    editFont = CreateFontW(-(int)(15 * S), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                           0, 0, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    SendMessageW(ipEdit, WM_SETFONT, (WPARAM)editFont, TRUE);
    SendMessageW(timeEdit, WM_SETFONT, (WPARAM)editFont, TRUE);
    if (old) DeleteObject(old);
    refresh();
}

/* Enter key inside a text box = Add / Check */
LRESULT CALLBACK EditProc(HWND h, UINT m, WPARAM a, LPARAM b) {
    if (m == WM_KEYDOWN && a == VK_RETURN) {
        if (page == ENDPOINT) searchRecords(); else addRecord();
        refresh();
        return 0;
    }
    if (m == WM_CHAR && a == VK_RETURN) return 0;
    if (m == WM_KEYDOWN && a == VK_TAB) {
        if (page != ENDPOINT) SetFocus(h == ipEdit ? timeEdit : ipEdit);
        return 0;
    }
    if (m == WM_CHAR && a == VK_TAB) return 0;
    return CallWindowProcW(oldEditProc, h, m, a, b);
}

LRESULT CALLBACK Proc(HWND w, UINT m, WPARAM a, LPARAM b) {
    switch (m) {
    case WM_CREATE: {
        win = w;
        HINSTANCE hi = GetModuleHandleW(NULL);
        ipEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 10, 10, w, NULL, hi, NULL);
        timeEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 10, 10, w, NULL, hi, NULL);
        oldEditProc = (WNDPROC)SetWindowLongPtrW(ipEdit, GWLP_WNDPROC, (LONG_PTR)EditProc);
        SetWindowLongPtrW(timeEdit, GWLP_WNDPROC, (LONG_PTR)EditProc);
        editBrush = CreateSolidBrush(RGB(255, 255, 255));
        return 0;
    }
    case WM_SIZE: resizeUI(); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_CTLCOLOREDIT:
        SetBkColor((HDC)a, RGB(255, 255, 255));
        return (LRESULT)editBrush;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(w, &ps);
        paint(dc);
        EndPaint(w, &ps);
        return 0;
    }
    case WM_COMMAND:
        if (HIWORD(a) == EN_CHANGE && page == ENDPOINT) InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_MOUSEMOVE:
        mouseX = GET_X_LPARAM(b) / S;
        mouseY = GET_Y_LPARAM(b) / S;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN: {
        float px = GET_X_LPARAM(b) / S, py = GET_Y_LPARAM(b) / S;
        SetFocus(w);
        for (int i = (int)hits.size() - 1; i >= 0; i--) {
            if (hits[i].r.Contains(px, py)) {
                std::function<void()> fn = hits[i].fn;   // copy: repaint clears the list
                fn();
                refresh();
                break;
            }
        }
        return 0;
    }
    case WM_MOUSEWHEEL:
        scrollPos += GET_WHEEL_DELTA_WPARAM(a) > 0 ? -3 : 3;
        if (scrollPos < 0) scrollPos = 0;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = (MINMAXINFO*)b;
        mm->ptMinTrackSize.x = 1000;
        mm->ptMinTrackSize.y = 650;
        return 0;
    }
    case WM_DESTROY:
        saveData();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, a, b);
}

int WINAPI WinMain(HINSTANCE h, HINSTANCE, LPSTR, int) {
    SetProcessDPIAware();                       // sharp text on 125% / 150% screens
    G::GdiplusStartupInput in;
    ULONG_PTR token;
    G::GdiplusStartup(&token, &in, NULL);
    loadData();

    WNDCLASSW wc = {};
    wc.lpfnWndProc = Proc;
    wc.hInstance = h;
    wc.lpszClassName = L"NidsDashboard";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    RegisterClassW(&wc);

    HWND w = CreateWindowW(wc.lpszClassName, L"Network Intrusion Detection Simulator",
                           WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                           CW_USEDEFAULT, CW_USEDEFAULT, 1280, 820, NULL, NULL, h, NULL);
    if (!w) return 0;
    ShowWindow(w, SW_SHOWMAXIMIZED);
    UpdateWindow(w);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (editFont) DeleteObject(editFont);
    DeleteObject(editBrush);
    G::GdiplusShutdown(token);
    return (int)msg.wParam;
}

/* Terminal entry: the dashboard opens only after typing START */
int main() {
    std::cout << "Network Intrusion Detection Simulator\n";
    string cmd;
    while (true) {
        std::cout << "Type START to open the dashboard: ";
        if (!std::getline(std::cin, cmd)) return 0;
        if (cmd == "START") break;
        std::cout << "Unknown command.\n";
    }
    std::cout << "Opening dashboard... (close the window to exit)" << std::endl;
    return WinMain(GetModuleHandleW(NULL), NULL, NULL, SW_SHOW);
}
//cd "C:\Users\abeer\Desktop\vscode\C++"
//.\nids.exe
# Network Intrusion Detection Simulator
![Dashboard](Dashboard.png)

This project simulates how an intrusion detection system tracks network activity. Users record login and file access events through a graphical dashboard. After 5 failed attempts, the IP address is automatically blacklisted and a security alert is created.

It is a simulator: it works on manually entered data and does not monitor real network traffic.

## Features
- Add, update, delete, search and sort activity records
- Automatic and manual IP blocking
- Security alerts and pending activity queue
- Charts for severity, activity type and trends
- Data saved in text files

## Data structures used
Vector, Queue, Stack, Hash Table, Binary Search Tree, Merge Sort

## How to run (Windows, MinGW)
```
g++ -std=c++11 DsaProject.cpp -o nids.exe -lgdiplus -lgdi32
.\nids.exe
```
Type `START` to open the dashboard.

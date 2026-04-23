
# NetSpectre

NetSpectre is a Real-Time 3D Network Defense Engine.

It captures network traffic in real-time (using Scapy), aggregates flows, and streams the data via WebSockets to a beautiful 3D frontend interface powered by Three.js and 3d-force-graph.

## Components

- **Backend:** Python-based packet sniffer, flow aggregator, and WebSocket streamer.
- **Frontend:** HTML/JS/CSS frontend displaying a 3D visualization of network flows, threat intel feeds, and system status.

## Setup

1. **Backend:**
    - Requires Python 3.
    - Install dependencies: `pip install -r backend/requirements.txt`
    - Run: `python backend/main.py --mode live` (requires root/admin privileges for packet capture).

2. **Frontend:**
    - Open `frontend/index.html` in your browser.

## Features

- Real-time packet capture and flow aggregation.
- 3D network topology visualization.
- Basic threat detection and logging.
- Support for live capture and simulated traffic modes.

<img width="1470" height="956" alt="Screenshot 2026-04-23 at 22 09 42" src="https://github.com/user-attachments/assets/9af18e90-2533-4569-919a-6cc3888eabff" />




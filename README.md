# Networks and Communications Portfolio

## Introduction
This repository contains a collection of network programming projects developed for **CSC 361: Computer Communications and Networks**. The projects demonstrate a deep understanding of the TCP/IP protocol stack, featuring low-level socket programming and traffic analysis using raw packet parsing.

## Course Overview
The coursework focused on the principles governing the Internet, including:
* **Application Layer:** HTTP/1.1, DNS, and TLS handshake mechanisms.
* **Transport Layer:** TCP connection management (3-way handshake, teardown), flow control, and UDP.
* **Network Layer:** IP addressing, packet fragmentation, and routing algorithms.
* **Link Layer:** Packet framing and Ethernet basics.

---

## Projects

### Assignment 1: Web Tester (Application Layer)
* **Description:** A custom HTTP/1.1 client built from scratch using Python sockets. It connects to web servers to analyze their configuration and supported protocols.
* **Key Features:**
  * **Socket Implementation:** Manually constructs HTTP GET requests and parses raw responses without high-level libraries like `requests`.
  * **Protocol Analysis:** Detects HTTP/2 support via SSL/TLS ALPN negotiation.
  * **Feature Detection:** Identifies password-protected sites (401 status), parses cookies, and handles HTTP redirects (301-308).
* **Tech Stack:** Python 3, `socket`, `ssl`.

### Assignment 2: TCP Traffic Analyzer (Transport Layer)
* **Description:** A tool that reads raw PCAP files to analyze TCP flow behavior, connection states, and performance metrics.
* **Key Features:**
  * **Packet Parsing:** Uses `struct` to unpack Ethernet, IP, and TCP headers byte-by-byte.
  * **State Tracking:** Tracks connection status (Complete, Reset, Open) by monitoring SYN, FIN, and RST flags.
  * **Statistical Analysis:** Calculates Round Trip Time (RTT), throughput, and window size scaling for complete connections.
* **Tech Stack:** Python 3, `struct`.

### Assignment 3: IP Traffic Analyzer (Network Layer)
* **Description:** A network trace analysis tool that reconstructs the path packets take through the network (similar to `traceroute`) by analyzing captured traffic.
* **Key Features:**
  * **Route Reconstruction:** Identifies intermediate routers by sorting packets based on Time-To-Live (TTL) values.
  * **Fragmentation Analysis:** identifying fragmented IP packets using offset and "More Fragments" flags.
  * **Latency Calculation:** Computes the average RTT and standard deviation between the source and every hop in the route.
* **Tech Stack:** Python 3, `struct`.

# SIP KIE laboratory
Independent laboratory interoperability experiments for the dissertation. All signaling runs inside a network namespace with loopback only. No external SIP servers or real subscriber data.
## Stage 1
Kamailio stateless SIP proxy, SIPp UAC/UAS call dialogs, separate OPTIONS KIE agents. Test byte-exact authenticated request/response exchange, rejection of invalid reports, coexistence with ordinary INVITE/ACK/BYE traffic, and independently decode PCAP. Paired baseline/coexistence trials on five runners. No claim of full SBC or TICD validation.
## Later stages
Paired load study, UDP/TCP/TLS and NetEm, size limits, standby, independent transaction counters, then TICD commissioning/calibration and evaluation.
Run the workflow in Actions. Raw results, versions, PCAP, and summary are retained as artifacts.
References: RFC 3261; Kamailio 5.7 core cookbook; SIPp integrated scenarios.

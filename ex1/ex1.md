NetSecAdvanced Lab - Winter Semester 2026 (VU 389.160)
CN Group, Institute of Telecommunications, TU Wien


Instructions
For every [rep-…] key, please fill out the corresponding field in the form on TUWEL. Throughout the exercises you will be asked to prepare some material (plots, codes, etc.). Upload these files - using names as asked - in the section “Upload Files” in TUWEL.

Important! Completing the tutorial is a necessary condition for passing the NetSec Advanced Lab. “Completing the tutorial” means completing rep-1 through rep-20 (Section 4.2). Except for detection of copy or serious inconsistencies in the attached solutions, completing the tutorial gives 12 points for passing the NetSec Advanced Lab subject.



Points for the tutorial: Probably only one person of the team will answer the following questions. That’s okay! Attention: The second person won’t get the points for the tutorial automatically! After your partner has finished an exercise please log in to TUWEL: You will find the answers already pre-written in the correct fields. Just click through the whole exercise, and you will also get the points.

NetSec Advanced Lab: Covert Channels


0. Introduction
From [1]:

“A covert channel is a parasitic communication channel used to clandestinely convey information and bypass security barriers. The information in a covert channel travels in hidden places, which are unexpected but for the sender and the receiver of the data.”

Covert channels are used in communication networks to conceal the leakage of confidential information as well as to hide the evidence of communication patterns between hosts. Such non-legitimate communications may be carried out by users to circumvent censorship, e.g. in situations where communication itself must remain secret. However, covert channels can also be used by malwares, hackers, criminals, or terrorists to plan, coordinate, and conceal attacks [2,3]. In this way, covert channels are a serious threat for companies and governments.


References:

[1] Iglesias F, Annessi R, Zseby T. DAT detectors: uncovering TCP/IP covert channels by descriptive analytics. Sec. and Commun. Netw. 9, 15 (October 2016), 3011-3029.

[2] Zielinska E, Mazurczyk W, Szczypiorski K. Trends in steganography. Communication ACM 2014; Volume 57 Issue 3: pp.86-95.

[3] Mazurczyk W, Caviglione L. Information hiding as a challenge for malware detection. Security Privacy, IEEE 2015; Volume 13 Issue 2: pp.89-93.



Structure of the exercises
This lab explores the concept and use of covert channels in TCP/IP networks as well as methodologies for detecting them. Students take on the role of Network Security staff and solve problems presented in four exercises:

(Online) In Exercise 1 we explore methods for capturing, filtering, and analyzing traffic in order to discover and decode a simple, quite isolated covert channel.

(Online) Exercise 2 is analogous to Exercise 1 but involving a different type of covert channel and less guidance.

(Offline) In Exercise 3 students must search for a covert channel in pcaps with multiple communication flows. Here traffic is analyzed in a forensic manner.

In Exercise 4 students take on the role of an attacker and make use of a covert channel to hiddenly send commands to a malware backdoor installed on an opponent’s machine.



Requirements
We suggest the use of the following tools, but feel free to use your own methods:

tcpdump, Wireshark, tshark, Python, RapidMine, Scapy, tgn, netcat, LibreOffice, and some scripts developed by the TUWien CN Group team.
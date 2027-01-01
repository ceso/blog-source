---
title: "Whoami"
description: "Uruguayan rock climber nerd in love with learning new stuff all the time"
images: ["/images/site/whoami.png"]
aliases: ["about-me", "contact"]
layout: default
---

{{< terminal prompt="ceso@onikenaz:~$" >}}
$ whoami
Uruguayan rock climber nerd in love with learning new stuff all the time
CyberSec enthusiast, wanting to make a jump into it in the future

$ fastfetch
{{< terminal_image src="images/site/av01.jpg" alt="Ceso climbing a rock wall" colors="281a0d,292219,2d595d,342615,4d341c,5a8c94,604c2d,6c655b,8e765e,919290,988b71,9a5e25,a1a19f,aeb1b1,b1bbc3,bac4cb,c89e5a,cfb3a6,d5c9b5,d9d5d0" >}}
OS: CesOS (rolling release)
Kernel: Uruguayan
Host: currently living in Germany
Packages: OSCP, OSEP (offsec)
Groups: devops, climbers, nerds
Locale: es_UY (native)
        en_US (fluent)
        de_DE (telc B2)
        it_IT (learning)
Theme: existentialism, absurdism,
       nihilism, taoism, epicureanism
Library: psychological fiction,
         social criticism, dystopias,
         fantasy, manga, anime, comics
Battery: 100% cheese
{{< /terminal_image >}}

$ lsmod
Module       Size  Used by
linux       65536  4 redhat,fedora,debian,gentoo
scripting   20480  2 bash,python
cloud       32768  4 aws,azure,nutanix,vmware
containers  16384  2 podman,docker
automation  32768  3 ansible,terraform,puppet
ci_cd       45056  5 jenkins,github_actions,azure_devops,bitbucket,nexus
databases   24576  3 postgresql,cloudnativepg,mysql
services    36864  5 apache,nginx,haproxy,tomcat,postfix
network     36864  5 mikrotik,technitium,bind,keepalived,wireshark
monitoring  24576  4 grafana,nagios,cacti,collectd
security    49152  7 nmap,burp,metasploit,bloodhound,mimikatz,sast,dast

$ strace -c ceso
% time   calls  errors  syscall
------  ------  ------  -------------
 42.00    8760          learn
 20.00     100      99  break_and_fix
 18.00       8       7  climb
 10.00      99          try_harder
  6.00       3       2  der_die_das
  3.99       1          rtfm
  0.01     404     404  sleep
  0.00       0          give_up
------  ------  ------  -------------
100.00    9375     512  total

$ lsof -c learn | awk '{print $3,$4,$NF}'
USER FD NAME
necessity cwd /rabbit_hole
necessity DEL /sleep
necessity 3r /the_docs
necessity 4r /87_more_tabs
necessity 5w /one_last_test

$ tcpdump -i lo
23:10 IP book > brain: one_sentence
23:11 IP brain > brain: a_question
23:58 IP brain > brain: another_question
00:32 IP past > brain: remember_this?
01:24 IP brain > sleep: Flags [S]
01:25 IP brain > sleep: Flags [S]
02:13 IP future > brain: what_if
02:14 IP brain: ICMP calm unreachable
03:47 IP brain > brain: a_question
06:29 IP sleep > brain: Flags [S.]
06:30 IP alarm > sleep: Flags [R]
11 packets captured
12 packets received by filter
1 packet dropped by kernel:
  why_did_i_come_to_the_kitchen
{{< /terminal >}}

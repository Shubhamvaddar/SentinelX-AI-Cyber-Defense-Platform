# SentinelX Zeek JSON Policy (deploy to /opt/zeek/share/zeek/site/local.zeek)
@load policy/tuning/json-logs
@load frameworks/files/hash-all-files

redef LogAscii::use_json = T;
redef Site::local_nets = { 10.10.10.0/24, 192.168.122.0/24 };

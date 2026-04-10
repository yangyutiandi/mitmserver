sudo iptables -t nat -F PREROUTING

sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 8880
sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 4443

sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 143 -j REDIRECT --to-ports 1143
sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 993 -j REDIRECT --to-ports 9993

sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 110 -j REDIRECT --to-ports 1110
sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 995 -j REDIRECT --to-ports 9995

sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 587 -j REDIRECT --to-ports 5587
sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 25 -j REDIRECT --to-ports 2225
sudo iptables -t nat -A PREROUTING -i wlp58s0 -p tcp -m tcp --dport 465 -j REDIRECT --to-ports 4465

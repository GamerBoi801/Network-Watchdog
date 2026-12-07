echo "Gateway:   $(ip route | awk '/default/ {print $3; exit}')"
echo "Interface: $(ip route | awk '/default/ {print $5; exit}')"
echo "My IP:     $(ip route get 1.1.1.1 | awk '{print $7; exit}')"
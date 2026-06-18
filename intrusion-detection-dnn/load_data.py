from scapy.all import sniff, get_if_list, IP, TCP, UDP
from collections import defaultdict
import time
import csv
import socket

# إعداد الحدود
MAX_PACKETS = 100
MAX_DURATION = 60
start_time = time.time()

# تخزين البيانات المحللة
collected_data = defaultdict(list)
session_stats = defaultdict(lambda: {"count": 0, "services": set(), "src_ports": set()})
dst_stats = defaultdict(lambda: {"sessions": set(), "services": set()})

# طباعة واجهات الشبكة المتاحة
interfaces = get_if_list()
for i, iface in enumerate(interfaces):
    print(f"{i + 1}: {iface}")

iface_index = int(input("[INPUT] اختر رقم واجهة الشبكة (أو اضغط Enter لاستخدام الافتراضية): ") or "0") - 1
selected_iface = interfaces[iface_index] if iface_index >= 0 else None
print(f"[INFO] سيتم استخدام الواجهة: {selected_iface if selected_iface else 'الافتراضية'}")

# تعريف الخصائص
properties = [
    "src_bytes", "dst_bytes", "same_srv_rate", "dst_host_srv_count",
    "dst_host_same_srv_rate", "flag", "logged_in", "srv_serror_rate",
    "diff_srv_rate", "protocol_type", "count", "dst_host_same_src_port_rate",
    "service", "dst_host_diff_srv_rate", "serror_rate"
]

# دالة لتحويل رقم المنفذ إلى خدمة
def get_service_name(port, protocol='tcp'):
    try:
        return socket.getservbyport(port, protocol)
    except (socket.error, ValueError):
        return "other"

# دالة لمعالجة الحزم
def packet_handler(packet):
    try:
        elapsed_time = time.time() - start_time
        if elapsed_time > MAX_DURATION:
            print("[INFO] تم الوصول إلى الحد الزمني. يتم إيقاف الالتقاط.")
            raise KeyboardInterrupt

        # استخراج البيانات
        data = {}
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            data["src_bytes"] = len(packet[IP].payload)
            data["dst_bytes"] = len(packet[IP].payload)

            # تحديد البروتوكول والخدمة
            if packet.haslayer(TCP):
                protocol = "tcp"
                service = get_service_name(packet[TCP].dport, 'tcp')
                flag = str(packet[TCP].flags)
                logged_in = 1 if packet[TCP].flags == 0x10 else 0
            elif packet.haslayer(UDP):
                protocol = "udp"
                service = get_service_name(packet[UDP].dport, 'udp')
                flag = "S0"
                logged_in = 0
            else:
                protocol = "other"
                service = "other"
                flag = "SF"
                logged_in = 0

            # تحديث البيانات
            data["protocol_type"] = protocol
            data["service"] = service
            data["flag"] = flag
            data["logged_in"] = logged_in

            # تحديث الجلسات
            session_key = (src_ip, dst_ip)
            session_stats[session_key]["count"] += 1
            session_stats[session_key]["services"].add(service)
            session_stats[session_key]["src_ports"].add(packet[IP].sport)

            # تحديث إحصائيات الوجهة
            dst_stats[dst_ip]["sessions"].add(session_key)
            dst_stats[dst_ip]["services"].add(service)

            # حساب المعدلات
            session_count = session_stats[session_key]["count"]
            same_srv_count = len(session_stats[session_key]["services"])

            data["count"] = session_count
            data["same_srv_rate"] = round(same_srv_count / session_count, 2) if session_count > 0 else 0
            data["srv_serror_rate"] = 1.0 if flag == "S0" else 0.0
            data["diff_srv_rate"] = round(1 - data["same_srv_rate"], 2)

            dst_session_count = len(dst_stats[dst_ip]["sessions"])
            data["dst_host_srv_count"] = dst_session_count
            data["dst_host_same_srv_rate"] = round(
                len([s for s in dst_stats[dst_ip]["services"] if len(dst_stats[dst_ip]["services"]) == 1]) / dst_session_count, 2
            ) if dst_session_count > 0 else 0
            data["dst_host_same_src_port_rate"] = round(
                len(session_stats[session_key]["src_ports"]) / session_count, 2
            ) if session_count > 0 else 0
            data["dst_host_diff_srv_rate"] = round(
                len(dst_stats[dst_ip]["services"]) / dst_session_count, 2
            ) if dst_session_count > 0 else 0
            data["serror_rate"] = data["srv_serror_rate"]

            # تخزين البيانات
            for key in properties:
                collected_data[key].append(data.get(key, 0))

            # طباعة الحزمة المحللة
            print(f"[INFO] تحليل الحزمة: {data}")
        else:
            print("[WARNING] الحزمة لا تحتوي على طبقة IP، يتم تخطيها.")

    except Exception as e:
        print(f"[ERROR] حدث خطأ أثناء معالجة الحزمة: {e}")

# بدء التقاط الحزم
print("[INFO] بدء التقاط الحزم...")
try:
    sniff(iface=selected_iface, count=MAX_PACKETS, timeout=MAX_DURATION, prn=packet_handler)
    print("[INFO] انتهى التقاط الحزم.")
except KeyboardInterrupt:
    print("\n[INFO] تم إيقاف الالتقاط بواسطة المستخدم أو الحد الزمني.")
except Exception as e:
    print(f"[ERROR] حدث خطأ أثناء التقاط الحزم: {e}")

# حفظ البيانات في ملف CSV
output_file = "network_analysis_final.csv"
print(f"\n[INFO] يتم تصدير البيانات إلى {output_file}...")
try:
    max_rows = min(len(v) for v in collected_data.values())
    with open(output_file, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=properties)
        writer.writeheader()
        for i in range(max_rows):
            row = {key: collected_data[key][i] for key in properties}
            writer.writerow(row)
    print("[INFO] تم تصدير البيانات بنجاح.")
except Exception as e:
    print(f"[ERROR] حدث خطأ أثناء التصدير: {e}")
print("\n[INFO] تم إنهاء البرنامج.")

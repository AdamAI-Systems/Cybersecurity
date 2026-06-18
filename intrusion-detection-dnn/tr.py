from scapy.all import sniff, get_if_list, IP, TCP, UDP
from collections import defaultdict
import time
import csv

# إعداد الحدود
MAX_PACKETS = 100
MAX_DURATION = 60
start_time = time.time()

# قائمة لتخزين البيانات المحللة
collected_data = defaultdict(list)
session_stats = defaultdict(lambda: {"count": 0, "services": set(), "errors": 0, "src_ports": set()})

# طباعة قائمة واجهات الشبكة المتوفرة
print("[INFO] واجهات الشبكة المتاحة:")
interfaces = get_if_list()
for i, iface in enumerate(interfaces):
    print(f"{i + 1}: {iface}")

# السماح للمستخدم بتحديد واجهة الشبكة
iface_index = int(input("[INPUT] اختر رقم واجهة الشبكة (أو اضغط Enter لاستخدام الافتراضية): ") or "0") - 1
selected_iface = interfaces[iface_index] if iface_index >= 0 else None
print(f"[INFO] سيتم استخدام الواجهة: {selected_iface if selected_iface else 'الافتراضية'}")

# تعريف الخصائص المطلوبة
properties = [
    "src_bytes", "dst_bytes", "same_srv_rate", "dst_host_srv_count",
    "dst_host_same_srv_rate", "flag", "logged_in", "srv_serror_rate",
    "diff_srv_rate", "protocol_type", "count", "dst_host_same_src_port_rate",
    "service", "dst_host_diff_srv_rate", "serror_rate"
]

# دالة لمعالجة الحزم
def packet_handler(packet):
    try:
        elapsed_time = time.time() - start_time

        # تحقق من الوقت المنقضي
        if elapsed_time > MAX_DURATION:
            print("[INFO] تم الوصول إلى الحد الزمني. يتم إيقاف الالتقاط.")
            raise KeyboardInterrupt

        # استخراج البيانات الخاصة بكل حزمة
        data = {}
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            data["src_bytes"] = len(packet[IP].payload)
            data["dst_bytes"] = 0

            if packet.haslayer(TCP):
                protocol = "tcp"
                service = f"tcp-{packet[TCP].dport}"
                flag = str(packet[TCP].flags)
                logged_in = 1 if packet[TCP].flags == 0x10 else 0
            elif packet.haslayer(UDP):
                protocol = "udp"
                service = f"udp-{packet[UDP].dport}"
                flag = "S0"
                logged_in = 0
            else:
                protocol = "other"
                service = "other"
                flag = "SF"
                logged_in = 0

            data["protocol_type"] = protocol
            data["service"] = service
            data["flag"] = flag
            data["logged_in"] = logged_in

            # تحديث الجلسات
            session_key = (src_ip, dst_ip)
            session_stats[session_key]["count"] += 1
            session_stats[session_key]["services"].add(service)
            session_stats[session_key]["src_ports"].add(packet[IP].sport)

            session_count = session_stats[session_key]["count"]
            same_srv_count = len(session_stats[session_key]["services"])

            # حساب المعدلات
            data["count"] = session_count
            data["same_srv_rate"] = round(same_srv_count / session_count, 2) if session_count > 0 else 0
            data["srv_serror_rate"] = round(session_stats[session_key]["errors"] / session_count, 2) if session_count > 0 else 0
            data["diff_srv_rate"] = round(1 - data["same_srv_rate"], 2)

            # إحصائيات الوجهة
            dst_sessions = [k for k in session_stats.keys() if k[1] == dst_ip]
            dst_session_count = len(dst_sessions)
            data["dst_host_srv_count"] = dst_session_count
            data["dst_host_same_srv_rate"] = round(len([s for s in dst_sessions if len(session_stats[s]["services"]) == 1]) / dst_session_count, 2) if dst_session_count > 0 else 0
            data["dst_host_same_src_port_rate"] = round(len(session_stats[session_key]["src_ports"]) / session_count, 2) if session_count > 0 else 0
            data["dst_host_diff_srv_rate"] = round(len(session_stats[session_key]["services"]) / session_count, 2) if session_count > 0 else 0
            data["serror_rate"] = round(session_stats[session_key]["errors"] / session_count, 2) if session_count > 0 else 0

            # تحديث البيانات المجمعة
            for key in properties:
                collected_data[key].append(data.get(key, 0))

            print(f"[INFO] تم تحليل الحزمة بنجاح: {data}")
        else:
            print("[WARNING] الحزمة لا تحتوي على طبقة IP، يتم تخطيها.")

    except Exception as e:
        print(f"[ERROR] حدث خطأ أثناء معالجة الحزمة: {e}")

# التقاط الحزم
print("[INFO] بدء التقاط الحزم...")
try:
    sniff(iface=selected_iface, count=MAX_PACKETS, timeout=MAX_DURATION, prn=packet_handler)
    print("[INFO] انتهى التقاط الحزم.")
except KeyboardInterrupt:
    print("\n[INFO] تم إيقاف الالتقاط بواسطة المستخدم أو الحد الزمني.")
except Exception as e:
    print(f"[ERROR] حدث خطأ أثناء التقاط الحزم: {e}")

# حفظ البيانات في ملف CSV
output_file = "network_analys.csv"
print(f"\n[INFO] يتم تصدير البيانات إلى {output_file}...")
try:
    max_rows = min(len(v) for v in collected_data.values())  # التأكد من أن جميع الحقول لها نفس الطول
    with open(output_file, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=properties)
        writer.writeheader()
        for i in range(max_rows):  # التكرار حتى أقل عدد من القيم
            row = {key: collected_data[key][i] for key in properties}
            writer.writerow(row)
    print("[INFO] تم تصدير البيانات بنجاح.")
except Exception as e:
    print(f"[ERROR] حدث خطأ أثناء التصدير: {e}")

print("\n[INFO] تم إنهاء البرنامج.")

import torch
import torch.nn as nn
import pandas as pd
from sklearn.preprocessing import LabelEncoder, MinMaxScaler

# تحميل النموذج المدرب
class DNNModel(nn.Module):
    def __init__(self, input_size, hidden_size, output_size, dropout_rate=0.5):
        super(DNNModel, self).__init__()
        # طبقات الشبكة العصبية مع Dropout و Batch Normalization
        self.fc1 = nn.Linear(input_size, hidden_size)
        self.bn1 = nn.BatchNorm1d(hidden_size)  # Batch Normalization
        self.fc2 = nn.Linear(hidden_size, hidden_size)
        self.bn2 = nn.BatchNorm1d(hidden_size)  # Batch Normalization
        self.fc3 = nn.Linear(hidden_size, output_size)
        self.relu = nn.ReLU()
        self.dropout = nn.Dropout(dropout_rate)  # Dropout

    def forward(self, x):
        x = self.relu(self.bn1(self.fc1(x)))  # طبقة 1 مع Batch Normalization
        x = self.dropout(x)  # تطبيق Dropout
        x = self.relu(self.bn2(self.fc2(x)))  # طبقة 2 مع Batch Normalization
        x = self.dropout(x)  # تطبيق Dropout
        x = self.fc3(x)      # طبقة 3
        return x

        
# إعداد المتغيرات الأساسية
input_size = 15  # عدد الخصائص المدخلة
hidden_size = 128
output_size = 2  # عدد الفئات (normal, anomaly)

model = DNNModel(input_size, hidden_size, output_size)
model.load_state_dict(torch.load('mymodel.pth', weights_only=True))
model.eval()
print("Model loaded successfully!")

# تحميل البيانات الجديدة
path = 'network_analysis_final.csv'
data = pd.read_csv(path)
print("Data loaded successfully!")

# معالجة البيانات الجديدة
categorical_columns = ['protocol_type', 'service', 'flag']
encoders = {}  # تخزين التشفيرات

# ترميز الأعمدة النصية
for col in categorical_columns:
    print(f"Encoding column: {col}")
    encoder = LabelEncoder()
    data[col] = encoder.fit_transform(data[col])
    encoders[col] = encoder

# توحيد البيانات باستخدام MinMaxScaler
scaler = MinMaxScaler()
data_normalized = scaler.fit_transform(data)

# تحويل البيانات إلى Tensor
input_tensor = torch.FloatTensor(data_normalized)

# تمرير البيانات عبر النموذج للحصول على التنبؤات
with torch.no_grad():
    predictions = model(input_tensor)
    predicted_classes = torch.argmax(predictions, dim=1)

# طباعة النتائج
print("Predictions:", predicted_classes.numpy())

label_encoder_class = LabelEncoder()
label_encoder_class.fit(['normal', 'anomaly'])  # تأكد من ملائمة الفئات كما في التدريب

predicted_labels = label_encoder_class.inverse_transform(predicted_classes.numpy())

print("Predictions:", predicted_labels)
# TxT — Vercel API

## ফাইল
- `app.py` — মূল Flask API
- `requirements.txt` — Python প্যাকেজ
- `.python-version` — Python 3.12
- `README.md` — এই নির্দেশিকা

## Vercel-এ প্রকাশ
1. ZIP Extract করুন।
2. এই ফোল্ডারের ভেতরের সব ফাইল GitHub রিপোজিটরির Root-এ আপলোড করুন।
3. Vercel Dashboard → Add New → Project থেকে ওই রিপোজিটরি Import করুন।
4. Root Directory-তে প্রকল্পের মূল ফোল্ডার নির্বাচন করুন।
5. Framework Preset `Other` রাখুন (Flask স্বয়ংক্রিয়ভাবে শনাক্ত হওয়ার কথা)।
6. Build Command এবং Output Directory ফাঁকা রাখুন।
7. Deploy চাপুন।

**গুরুত্বপূর্ণ:** এই Flask প্রকল্পের জন্য পুরোনো `vercel.json` Rewrite রাখা হয়নি। Vercel-এর Flask zero-configuration detection Root-এর `app.py` থেকে অ্যাপ শনাক্ত করে।

## পরীক্ষা
- `/` — API পরিচিতি ও রুটসমূহ
- `/health` — স্বাস্থ্য পরীক্ষা; সচল হলে JSON-এ `সচল` দেখাবে
- `POST /add` — JSON body দিয়ে বন্ধু যোগ করার অনুরোধ

POST উদাহরণ (নিজের অনুমোদিত অ্যাকাউন্টের তথ্য ব্যবহার করুন):

```json
{
  "uid": "YOUR_UID",
  "password": "YOUR_PASSWORD",
  "friend_id": "FRIEND_ID"
}
```

POST অনুরোধে `Content-Type: application/json` দিতে হবে। অ্যাকাউন্টের পাসওয়ার্ড URL-এ পাঠাবেন না। পুরোনো `/add/UID/PASSWORD/FRIEND_ID` GET রুটটি সামঞ্জস্যের জন্য রাখা হয়েছে, তবে URL-এ পাসওয়ার্ড থাকায় এটি ব্যবহার না করাই নিরাপদ।

## সীমাবদ্ধতা
ZIP তৈরি ও লোকাল রুট পরীক্ষা করা হয়েছে; তোমার Vercel অ্যাকাউন্টে Deploy না করে লাইভ ডোমেইন সফল হয়েছে বলে নিশ্চিত করা সম্ভব নয়। Deploy-এর পর `/health` খুলে পরীক্ষা করো।

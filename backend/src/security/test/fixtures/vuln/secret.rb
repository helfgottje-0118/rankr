# EXPECT secrets
API_KEY = "sk_live_a9ZkQ1m3Xp7Vt2Lr8Nf4Wd6"
def connect; Net::HTTP.get(URI("https://api.example.com?k=#{API_KEY}")); end

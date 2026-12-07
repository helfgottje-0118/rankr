API_KEY = ENV["API_KEY"]                                        # from env
def connect; Net::HTTP.get(URI("https://api.example.com?k=#{API_KEY}")); end

package main
import ("net/http"; "os"; "io")
func h(w http.ResponseWriter, r *http.Request) {
	f := r.URL.Query().Get("file")                      // EXPECT path-traversal
	data, _ := os.ReadFile("/srv/files/" + f)
	io.WriteString(w, string(data))
}

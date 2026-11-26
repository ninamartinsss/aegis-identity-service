package main

import (
 "crypto/hmac"
 "crypto/rand"
 "crypto/sha256"
 "crypto/subtle"
 "encoding/hex"
 "encoding/json"
 "io"
 "log"
 "net/http"
 "os"
 "strings"
 "sync"
 "time"
)

type user struct { salt, hash []byte; role string }
type session struct { email string; expires time.Time }
type server struct { mu sync.Mutex; users map[string]user; sessions map[[32]byte]session }
type credentials struct { Email string `json:"email"`; Password string `json:"password"` }

func random(n int) []byte { b:=make([]byte,n); if _,err:=rand.Read(b);err!=nil {panic(err)}; return b }

// PBKDF2-HMAC-SHA256, one 32-byte block, 600,000 iterations.
func derive(password string,salt []byte) []byte {
 m:=hmac.New(sha256.New,[]byte(password))
 m.Write(salt);m.Write([]byte{0,0,0,1});u:=m.Sum(nil)
 out:=append([]byte(nil),u...)
 for i:=1;i<600000;i++ { m.Reset();m.Write(u);u=m.Sum(u[:0]);for j:=range out {out[j]^=u[j]} }
 return out
}
func newServer(admin,password string)*server{
 s:=&server{users:map[string]user{},sessions:map[[32]byte]session{}}
 if admin!=""&&len(password)>=12 {salt:=random(16);s.users[strings.ToLower(strings.TrimSpace(admin))]=user{salt,derive(password,salt),"admin"}}
 return s
}
func reply(w http.ResponseWriter,status int,v any){w.Header().Set("Content-Type","application/json");w.Header().Set("Cache-Control","no-store");w.WriteHeader(status);json.NewEncoder(w).Encode(v)}
func fail(w http.ResponseWriter,status int,msg string){reply(w,status,map[string]string{"error":msg})}
func decode(w http.ResponseWriter,r *http.Request)(credentials,bool){
 var c credentials;d:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));d.DisallowUnknownFields()
 if d.Decode(&c)!=nil||d.Decode(new(any))!=io.EOF {fail(w,400,"invalid JSON");return c,false}
 c.Email=strings.ToLower(strings.TrimSpace(c.Email))
 if !strings.Contains(c.Email,"@")||len(c.Email)>254||len(c.Password)<12||len(c.Password)>128 {fail(w,400,"invalid credentials format");return c,false}
 return c,true
}
func(s *server)register(w http.ResponseWriter,r *http.Request){
 c,ok:=decode(w,r);if !ok{return}
 salt:=random(16);u:=user{salt,derive(c.Password,salt),"member"}
 s.mu.Lock();defer s.mu.Unlock()
 if _,exists:=s.users[c.Email];exists{fail(w,409,"account exists");return}
 s.users[c.Email]=u;reply(w,201,map[string]string{"email":c.Email,"role":u.role})
}
func(s *server)login(w http.ResponseWriter,r *http.Request){
 c,ok:=decode(w,r);if !ok{return}
 s.mu.Lock();u,exists:=s.users[c.Email];s.mu.Unlock()
 if !exists{u.salt=make([]byte,16);u.hash=make([]byte,32)}
 if subtle.ConstantTimeCompare(derive(c.Password,u.salt),u.hash)!=1||!exists{fail(w,401,"invalid credentials");return}
 token:=hex.EncodeToString(random(32))
 s.mu.Lock();defer s.mu.Unlock()
 now:=time.Now();for k,v:=range s.sessions{if !now.Before(v.expires){delete(s.sessions,k)}}
 s.sessions[sha256.Sum256([]byte(token))]=session{c.Email,now.Add(time.Hour)}
 reply(w,200,map[string]any{"token":token,"expires_in":3600,"token_type":"Bearer"})
}
func(s *server)protected(role string,next http.HandlerFunc)http.HandlerFunc{
 return func(w http.ResponseWriter,r *http.Request){
  token,ok:=strings.CutPrefix(r.Header.Get("Authorization"),"Bearer ")
  if !ok||len(token)!=64{fail(w,401,"unauthorized");return}
  key:=sha256.Sum256([]byte(token))
  s.mu.Lock();sess,ok:=s.sessions[key];u:=s.users[sess.email]
  if ok&&!time.Now().Before(sess.expires){delete(s.sessions,key);ok=false}
  s.mu.Unlock()
  if !ok{fail(w,401,"unauthorized");return}
  if role!=""&&u.role!=role{fail(w,403,"forbidden");return}
  r.Header.Set("X-Aegis-Email",sess.email);next(w,r)
 }
}
func(s *server)routes()http.Handler{
 m:=http.NewServeMux()
 m.HandleFunc("GET /health",func(w http.ResponseWriter,r *http.Request){reply(w,200,map[string]string{"status":"ok"})})
 m.HandleFunc("POST /register",s.register)
 m.HandleFunc("POST /login",s.login)
 m.HandleFunc("GET /me",s.protected("",func(w http.ResponseWriter,r *http.Request){
  email:=r.Header.Get("X-Aegis-Email");s.mu.Lock();u:=s.users[email];s.mu.Unlock()
  reply(w,200,map[string]string{"email":email,"role":u.role})
 }))
 m.HandleFunc("GET /admin",s.protected("admin",func(w http.ResponseWriter,r *http.Request){reply(w,200,map[string]string{"status":"authorized"})}))
 m.HandleFunc("POST /logout",s.protected("",func(w http.ResponseWriter,r *http.Request){
  token,_:=strings.CutPrefix(r.Header.Get("Authorization"),"Bearer ")
  s.mu.Lock();delete(s.sessions,sha256.Sum256([]byte(token)));s.mu.Unlock();w.WriteHeader(204)
 }))
 return m
}
func main(){
 admin,pw:=os.Getenv("AEGIS_ADMIN_EMAIL"),os.Getenv("AEGIS_ADMIN_PASSWORD")
 if(admin!=""||pw!="")&&(admin==""||len(pw)<12){log.Fatal("configure both admin variables and a password of at least 12 characters")}
 s:=newServer(admin,pw)
 h:=&http.Server{Addr:":8080",Handler:s.routes(),ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:15*time.Second,IdleTimeout:30*time.Second}
 log.Fatal(h.ListenAndServe())
}

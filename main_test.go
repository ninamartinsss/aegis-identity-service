package main

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestDerive(t *testing.T) {
 got:=hex.EncodeToString(derive("password",[]byte("salt")))
 if got!="669cfe52482116fda1aa2cbe409b2f56c8e4563752b7a28f6eaab614ee005178" {t.Fatal(got)}
}
func TestFlow(t *testing.T) {
 s:=newServer("admin@example.test","admin-test-password")
 h:=s.routes()
 call:=func(method,path,body,token string,code int)*httptest.ResponseRecorder {
  t.Helper()
  r:=httptest.NewRequest(method,path,strings.NewReader(body))
  if token!="" {r.Header.Set("Authorization","Bearer "+token)}
  w:=httptest.NewRecorder();h.ServeHTTP(w,r)
  if w.Code!=code {t.Fatalf("%s %s: got %d want %d: %s",method,path,w.Code,code,w.Body.String())}
  return w
 }
 c:=`{"email":"member@example.test","password":"member-test-password"}`
 call("GET","/health","","",200)
 call("POST","/register",c,"",201)
 call("POST","/register",c,"",409)
 call("POST","/register",`{"email":"x@y","password":"long-password","role":"admin"}`,"",400)
 call("POST","/login",`{"email":"member@example.test","password":"wrong-password"}`,"",401)
 login:=func(c string)string{
  var v map[string]any
  json.Unmarshal(call("POST","/login",c,"",200).Body.Bytes(),&v)
  return v["token"].(string)
 }
 token:=login(c)
 call("GET","/me","",token,200)
 call("GET","/admin","",token,403)
 call("GET","/me","","",401)
 call("POST","/logout","",token,204)
 call("GET","/me","",token,401)
 a:=login(`{"email":"admin@example.test","password":"admin-test-password"}`)
 call("GET","/admin","",a,200)
 k:=sha256.Sum256([]byte(a))
 v:=s.sessions[k];v.expires=time.Now().Add(-time.Second);s.sessions[k]=v
 call("GET","/admin","",a,401)
}

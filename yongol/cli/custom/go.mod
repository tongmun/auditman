module auditman

go 1.23

require (
	github.com/gin-gonic/gin v1.12.0
	github.com/tangine/tangstd/go v1.0.2
	github.com/coder/websocket v1.8.15
	github.com/tongmun/tongmun/go v0.0.1
	go.yaml.in/yaml/v3 v3.0.6
)

replace github.com/tongmun/tongmun/go => ../../../../tongmun/go

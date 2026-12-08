package main

import (
	"github.com/bukahou/akasha/internal/op"
	"github.com/bukahou/akasha/internal/server"
)

// policyByKind 协议端点的种类 → 全局中间件里的待遇 (限流分类与跨源放行)。
//
// 跨源只放行不靠 cookie 认证的端点 (客户端认证、Bearer、公开数据): 浏览器不会自动附带这些
// 凭据。浏览器顶级导航的端点 (授权请求、登出) 不放行。没列在这里的种类按 ClassBrowser、
// 不放行跨源处理 (零值), 测试要求每个种类都列出。
var policyByKind = map[op.EndpointKind]server.RoutePolicy{
	op.KindBrowser:    {Class: server.ClassBrowser},
	op.KindClientAuth: {Class: server.ClassToken, CrossOrigin: true},
	op.KindBearer:     {Class: server.ClassUserinfo, CrossOrigin: true},
	op.KindPublic:     {Class: server.ClassPublic, CrossOrigin: true},
}

// routePolicies 由协议端点生成全局中间件认的路径表。其余 feature (登录页、联邦往返、
// 同意页) 的路径不列: 它们都是浏览器顶级导航, 按默认的 ClassBrowser、不放行跨源。
func routePolicies(endpoints []op.Endpoint) server.Routes {
	routes := server.Routes{}
	for _, e := range endpoints {
		routes[e.Path] = policyByKind[e.Kind]
	}
	return routes
}

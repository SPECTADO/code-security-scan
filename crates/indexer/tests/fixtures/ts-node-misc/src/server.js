const http = require("http");
const { findUser } = require("./resolvers");

function onRequest(req, res) {
  res.end(JSON.stringify(findUser(req.url)));
}

http.createServer(onRequest).listen(8080);

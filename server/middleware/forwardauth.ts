import { getSettings } from '@server/lib/settings';
import type { Request } from 'express';
import * as net from 'net';

// Check the socket address of the connection rather than req.ip, which can be
// set by the client through X-Forwarded-For.
export const isTrustedProxy = (req: Request): boolean => {
  const { trustedProxies } = getSettings().network;
  const socketAddress = req.socket.remoteAddress || '';
  const ipv4NormalizedSocketAddress = socketAddress.replace(/^::ffff:/, '');

  if (net.isIPv4(ipv4NormalizedSocketAddress)) {
    return (
      ipv4NormalizedSocketAddress === '127.0.0.1' ||
      trustedProxies.v4.includes(ipv4NormalizedSocketAddress)
    );
  }

  if (net.isIPv6(socketAddress)) {
    return socketAddress === '::1' || trustedProxies.v6.includes(socketAddress);
  }

  return false;
};

export const addForwardAuthHeaders: Middleware = async (req, res, next) => {
  const { trustProxy, forwardAuth } = getSettings().network;

  // getAuthHeaders() forwards these headers to the API during server-side
  // rendering. That request comes from loopback, which checkUser always trusts,
  // so the check on the original connection has to happen here. Otherwise any
  // client that can reach Seerr directly could spoof them.
  if (trustProxy && forwardAuth.enabled && isTrustedProxy(req)) {
    req.forwardAuth = {
      emailHeader: forwardAuth.emailHeader,
      userHeader: forwardAuth.userHeader,
    };
  }

  return next();
};

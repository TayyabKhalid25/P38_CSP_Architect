'use strict';

const path = require('node:path');
const express = require('express');
const cookieParser = require('cookie-parser');
const { initDb } = require('./db/database');
const { attachSession, errorHandler } = require('./middleware/security');
const { ERROR_CODES } = require('./contracts/schemas');
const fixturesRouter = require('./fixtures/fixturesRouter');
const authRouter = require('./routes/auth');
const adminRouter = require('./routes/admin');
const auditRouter = require('./routes/audit');
const engineRouter = require('./routes/engine');
const reportsRouter = require('./routes/reports');

/**
 * Creates and configures the Express application instance.
 * @returns {import('express').Application}
 */
function createApp() {
  initDb();

  const app = express();
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.use(
    express.json({
      limit: '100kb',
      type: ['application/json', 'application/csp-report', 'application/reports+json'],
    })
  );
  app.use(cookieParser());
  app.use(attachSession);

  const publicDir = path.join(__dirname, '../public');
  app.use(express.static(publicDir));

  app.get('/api/health', (_req, res) => {
    res.status(200).json({
      ok: true,
      data: {
        status: 'healthy',
        service: 'CSP Architect Workbench',
      },
    });
  });

  app.use('/fixtures', fixturesRouter);
  app.use('/api/auth', authRouter);
  app.use('/api/admin', adminRouter);
  app.use('/api/audit', auditRouter);
  app.use('/api/engine', engineRouter);
  app.use('/api/reports', reportsRouter);

  app.use('/api', (req, res) => {
    res.status(404).json({
      ok: false,
      error: {
        code: ERROR_CODES.ERR_NOT_FOUND,
        message: `API endpoint not found: ${req.method} ${req.originalUrl}`,
        details: null,
      },
    });
  });

  app.use(errorHandler);

  return app;
}

module.exports = { createApp };

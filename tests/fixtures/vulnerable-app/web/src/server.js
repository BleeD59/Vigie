const express = require('express');
const { requireAuth } = require('./auth');

const app = express();

app.get('/health', (req, res) => res.send('ok'));
// Protégée : garde d'authentification visible.
app.get('/api/factures/:id', requireAuth, (req, res) => res.json({ id: req.params.id }));
// Faille : suppression sans garde d'authentification visible.
app.delete('/api/factures/:id', (req, res) => res.sendStatus(204));

module.exports = app;

const express = require('express');
const https = require('https');
const crypto = require('crypto');
const axios = require('axios');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// ---------------------------------------------------------------------------
// Autenticação por API Key
// Variável no Railway: API_KEYS=central:chave1,maria:chave2
// O cliente envia o header:  x-api-key: <chave>
// ---------------------------------------------------------------------------
function carregarChaves() {
  return (process.env.API_KEYS || '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => {
      const idx = item.indexOf(':');
      return idx === -1
        ? { nome: 'sem-nome', chave: item }
        : { nome: item.slice(0, idx).trim(), chave: item.slice(idx + 1).trim() };
    })
    .filter((c) => c.chave);
}

const CHAVES = carregarChaves();

if (CHAVES.length === 0) {
  console.warn('ATENÇÃO: API_KEYS não configurada — todas as requisições serão bloqueadas.');
}

function compararSeguro(a, b) {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function autenticar(req, res, next) {
  const recebida = (req.get('x-api-key') || '').trim();
  const cliente = recebida && CHAVES.find((c) => compararSeguro(recebida, c.chave));

  if (!cliente) {
    console.warn(`Acesso negado em ${req.path} — IP ${req.ip}`);
    return res.status(401).json({ error: 'Não autorizado' });
  }

  req.cliente = cliente.nome;
  next();
}

// Health check público (não expõe nada sensível)
app.get('/health', (req, res) => res.json({ status: 'ok' }));

// Rota protegida
app.get('/serpro/token', autenticar, async (req, res) => {
  try {
    const certBase64 = process.env.CERTIFICADO_P12_BASE64;
    const certPassword = process.env.CERT_PASSWORD;
    const authorization = process.env.AUTHORIZATION_BASE64;
    const roleType = process.env.ROLE_TYPE || 'TERCEIROS';

    if (!certBase64 || !certPassword || !authorization) {
      return res.status(400).json({ error: 'Variáveis de ambiente faltando' });
    }

    const certBuffer = Buffer.from(certBase64, 'base64');

    const httpsAgent = new https.Agent({
      pfx: certBuffer,
      passphrase: certPassword,
    });

    const headers = {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Authorization': authorization,
      'Role-Type': roleType,
    };

    const body = new URLSearchParams({ grant_type: 'client_credentials' });

    const response = await axios.post(
      'https://autenticacao.sapi.serpro.gov.br/authenticate',
      body,
      { headers, httpsAgent }
    );

    console.log(`Token emitido para: ${req.cliente}`);
    return res.json(response.data);

  } catch (error) {
    console.error('Erro na autenticação com o Serpro:', error.response?.data || error.message);
    return res.status(500).json({ error: 'Falha na autenticação com o Serpro' });
  }
});

app.listen(PORT, () => {
  console.log(`Servidor rodando na porta ${PORT} — ${CHAVES.length} chave(s) carregada(s)`);
});

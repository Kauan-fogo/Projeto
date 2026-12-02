const path = require("path");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { createClient } = require("@supabase/supabase-js");
const { z } = require("zod");

// ======================================================
// 1. CONFIGURAÇÕES
// ======================================================

const app = express();

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(express.json({ limit: "20kb" }));

const PORT = process.env.PORT || 3000;

const { SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY } = process.env;

const missingEnv = ["SUPABASE_URL", "SUPABASE_SERVICE_ROLE_KEY"].filter(
  name => !process.env[name] || !process.env[name].trim()
);

if (missingEnv.length > 0) {
  throw new Error(`Variáveis de ambiente ausentes: ${missingEnv.join(", ")}`);
}

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Cliente único do Supabase (sem login, o backend acessa o banco direto)
const db = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: {
    autoRefreshToken: false,
    persistSession: false,
    detectSessionInUrl: false
  }
});

// ======================================================
// 2. SEGURANÇA BÁSICA
// ======================================================

app.use(helmet({ contentSecurityPolicy: false }));

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 200,
  standardHeaders: "draft-8",
  legacyHeaders: false
}));

// ======================================================
// 3. ARQUIVOS ESTÁTICOS (public/index.html)
// ======================================================

const publicDir = path.join(__dirname, "public");
app.use(express.static(publicDir));

// ======================================================
// 4. VALIDAÇÃO
// ======================================================

const transactionSchema = z.object({
  description: z.string().trim().min(2).max(200),
  amount: z.coerce.number().positive().finite(),
  type: z.enum(["income", "expense"]),
  category: z.string().trim().min(2).max(80),
  transaction_date: z.string().date()
});

function validate(schema, data) {
  const result = schema.safeParse(data);

  if (!result.success) {
    const error = new Error(
      result.error.issues[0]?.message || "Dados inválidos."
    );
    error.status = 400;
    error.details = result.error.issues;
    throw error;
  }

  return result.data;
}

function validUUID(value) {
  return typeof value === "string" && UUID_REGEX.test(value);
}

// ======================================================
// 5. STATUS
// ======================================================

app.get("/api", (req, res) => {
  res.json({ name: "Sistema Financeiro API", status: "online", version: "1.0.0" });
});

app.get("/api/health", (req, res) => {
  res.json({ status: "ok", service: "financeiro-backend" });
});

// ======================================================
// DIAGNÓSTICO (abra /api/diagnostico no navegador; remova depois de resolver)
// ======================================================

app.get("/api/diagnostico", async (req, res) => {
  const check = async (table) => {
    const { error } = await db.from(table).select("*", { head: true, count: "exact" }).limit(1);
    return error
      ? { ok: false, code: error.code, message: error.message, hint: error.hint }
      : { ok: true };
  };

  res.json({
    supabase_url: SUPABASE_URL,
    service_key_inicio: SUPABASE_SERVICE_ROLE_KEY.slice(0, 8) + "...",
    transactions: await check("transactions"),
    categories: await check("categories")
  });
});

// ======================================================
// 6. TRANSAÇÕES
// ======================================================

app.get("/api/transactions", async (req, res, next) => {
  try {
    const page = Math.max(1, Number(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 100));
    const offset = (page - 1) * limit;

    let query = db.from("transactions").select("*", { count: "exact" });

    if (["income", "expense"].includes(req.query.type)) {
      query = query.eq("type", req.query.type);
    }

    if (req.query.category) {
      query = query.eq("category", String(req.query.category));
    }

    if (req.query.from) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(req.query.from)) {
        return res.status(400).json({ error: "Data inicial inválida." });
      }
      query = query.gte("transaction_date", req.query.from);
    }

    if (req.query.to) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(req.query.to)) {
        return res.status(400).json({ error: "Data final inválida." });
      }
      query = query.lte("transaction_date", req.query.to);
    }

    const { data, error, count } = await query
      .order("transaction_date", { ascending: false })
      .range(offset, offset + limit - 1);

    if (error) throw error;

    res.json({
      transactions: data,
      pagination: { page, limit, total: count, pages: Math.ceil((count || 0) / limit) }
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/transactions/:id", async (req, res, next) => {
  try {
    if (!validUUID(req.params.id)) {
      return res.status(400).json({ error: "ID inválido." });
    }

    const { data, error } = await db
      .from("transactions")
      .select("*")
      .eq("id", req.params.id)
      .single();

    if (error || !data) {
      return res.status(404).json({ error: "Transação não encontrada." });
    }

    res.json({ transaction: data });
  } catch (error) {
    next(error);
  }
});

app.post("/api/transactions", async (req, res, next) => {
  try {
    const data = validate(transactionSchema, req.body);

    const { data: transaction, error } = await db
      .from("transactions")
      .insert(data)
      .select()
      .single();

    if (error) throw error;

    res.status(201).json({ message: "Transação criada.", transaction });
  } catch (error) {
    next(error);
  }
});

app.put("/api/transactions/:id", async (req, res, next) => {
  try {
    if (!validUUID(req.params.id)) {
      return res.status(400).json({ error: "ID inválido." });
    }

    const data = validate(transactionSchema.partial(), req.body);

    if (Object.keys(data).length === 0) {
      return res.status(400).json({ error: "Informe pelo menos um campo." });
    }

    const { data: transaction, error } = await db
      .from("transactions")
      .update(data)
      .eq("id", req.params.id)
      .select()
      .maybeSingle();

    if (error) throw error;

    if (!transaction) {
      return res.status(404).json({ error: "Transação não encontrada." });
    }

    res.json({ message: "Transação atualizada.", transaction });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/transactions/:id", async (req, res, next) => {
  try {
    if (!validUUID(req.params.id)) {
      return res.status(400).json({ error: "ID inválido." });
    }

    const { data, error } = await db
      .from("transactions")
      .delete()
      .eq("id", req.params.id)
      .select("id")
      .maybeSingle();

    if (error) throw error;

    if (!data) {
      return res.status(404).json({ error: "Transação não encontrada." });
    }

    res.json({ message: "Transação excluída." });
  } catch (error) {
    next(error);
  }
});

// ======================================================
// 7. DASHBOARD
// ======================================================

app.get("/api/dashboard/summary", async (req, res, next) => {
  try {
    let received = 0;
    let expenses = 0;
    let total = 0;
    let offset = 0;
    const batchSize = 1000;

    while (true) {
      const { data, error } = await db
        .from("transactions")
        .select("amount, type")
        .order("id")
        .range(offset, offset + batchSize - 1);

      if (error) throw error;

      for (const item of data) {
        const amount = Number(item.amount);
        if (item.type === "income") received += amount;
        else if (item.type === "expense") expenses += amount;
      }

      total += data.length;
      if (data.length < batchSize) break;
      offset += batchSize;
    }

    received = Number(received.toFixed(2));
    expenses = Number(expenses.toFixed(2));

    res.json({
      received,
      expenses,
      balance: Number((received - expenses).toFixed(2)),
      transactions_count: total
    });
  } catch (error) {
    next(error);
  }
});

// ======================================================
// 7.1 CATEGORIAS (CRUD)
// ======================================================

const categorySchema = z.object({
  name: z.string().trim().min(2).max(80)
});

app.get("/api/categories", async (req, res, next) => {
  try {
    const list = () => db.from("categories").select("id, name").order("name");

    let { data, error } = await list();
    if (error) throw error;

    // tabela vazia: cria as categorias padrão automaticamente
    if (data.length === 0) {
      const defaults = ["Salário", "Alimentação", "Moradia", "Transporte",
        "Educação", "Saúde", "Lazer", "Investimentos", "Outros"];
      const { error: seedError } = await db
        .from("categories")
        .insert(defaults.map(name => ({ name })));
      if (seedError) throw seedError;
      ({ data, error } = await list());
      if (error) throw error;
    }

    res.json({ categories: data });
  } catch (error) {
    next(error);
  }
});

app.post("/api/categories", async (req, res, next) => {
  try {
    const data = validate(categorySchema, req.body);

    const { data: category, error } = await db
      .from("categories")
      .insert(data)
      .select("id, name")
      .single();

    if (error) {
      if (error.code === "23505") {
        return res.status(409).json({ error: "Essa categoria já existe." });
      }
      throw error;
    }

    res.status(201).json({ message: "Categoria criada.", category });
  } catch (error) {
    next(error);
  }
});

app.put("/api/categories/:id", async (req, res, next) => {
  try {
    if (!validUUID(req.params.id)) {
      return res.status(400).json({ error: "ID inválido." });
    }

    const data = validate(categorySchema, req.body);

    const { data: old } = await db
      .from("categories")
      .select("name")
      .eq("id", req.params.id)
      .maybeSingle();

    if (!old) {
      return res.status(404).json({ error: "Categoria não encontrada." });
    }

    const { data: category, error } = await db
      .from("categories")
      .update(data)
      .eq("id", req.params.id)
      .select("id, name")
      .maybeSingle();

    if (error) {
      if (error.code === "23505") {
        return res.status(409).json({ error: "Essa categoria já existe." });
      }
      throw error;
    }

    // mantém as transações antigas ligadas ao novo nome
    if (old.name !== data.name) {
      const { error: updError } = await db
        .from("transactions")
        .update({ category: data.name })
        .eq("category", old.name);

      if (updError) throw updError;
    }

    res.json({ message: "Categoria atualizada.", category });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/categories/:id", async (req, res, next) => {
  try {
    if (!validUUID(req.params.id)) {
      return res.status(400).json({ error: "ID inválido." });
    }

    const { data: cat } = await db
      .from("categories")
      .select("name")
      .eq("id", req.params.id)
      .maybeSingle();

    if (!cat) {
      return res.status(404).json({ error: "Categoria não encontrada." });
    }

    const { count, error: countError } = await db
      .from("transactions")
      .select("id", { count: "exact", head: true })
      .eq("category", cat.name);

    if (countError) throw countError;

    if (count > 0) {
      return res.status(409).json({
        error: `Não é possível excluir: ${count} transação(ões) usam esta categoria.`
      });
    }

    const { error } = await db.from("categories").delete().eq("id", req.params.id);
    if (error) throw error;

    res.json({ message: "Categoria excluída." });
  } catch (error) {
    next(error);
  }
});

// ======================================================
// 8. FALLBACK E ERROS
// ======================================================

app.get("/{*splat}", (req, res, next) => {
  if (req.path.startsWith("/api")) return next();
  return res.sendFile(path.join(publicDir, "index.html"));
});

app.use((req, res) => {
  res.status(404).json({ error: "Rota não encontrada.", path: req.path });
});

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);

  const status = error.status || 500;

  if (status >= 500) {
    console.error("Erro interno:", error.code, error.message, error.details || "");
  }

  // tabela inexistente no Supabase: mostra a causa real na tela
  const missingTable = ["PGRST205", "42P01"].includes(error.code);

  res.status(status).json({
    error: missingTable
      ? "Tabela não encontrada no banco. Crie a tabela no SQL Editor do Supabase."
      : status >= 500
        ? `Erro no servidor: ${error.message || "desconhecido"}`
        : error.message,
    ...(error.details ? { details: error.details } : {})
  });
});

module.exports = app;

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Servidor iniciado na porta ${PORT}`);
  });
}

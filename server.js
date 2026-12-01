const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { createClient } = require("@supabase/supabase-js");
const { z } = require("zod");

// ======================================================
// 1. CONFIGURAÇÕES
// ======================================================

const app = express();

app.disable("x-powered-by");
app.use(express.json({ limit: "20kb" }));

const PORT = process.env.PORT || 3000;

const {
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  SUPABASE_SERVICE_ROLE_KEY,
  ADMIN_USER_ID,
  CORS_ORIGINS
} = process.env;

const requiredEnv = [
  "SUPABASE_URL",
  "SUPABASE_ANON_KEY",
  "SUPABASE_SERVICE_ROLE_KEY",
  "ADMIN_USER_ID"
];

const missingEnv = requiredEnv.filter(
  name => !process.env[name] || !process.env[name].trim()
);

if (missingEnv.length > 0) {
  console.error(
    "Variáveis de ambiente ausentes:",
    missingEnv.join(", ")
  );

  throw new Error(
    `Variáveis de ambiente ausentes: ${missingEnv.join(", ")}`
  );
}

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const ADMIN_USER_ID_CLEAN = ADMIN_USER_ID.trim();

if (!UUID_REGEX.test(ADMIN_USER_ID_CLEAN)) {
  console.error("ADMIN_USER_ID inválido:", {
    configurado: Boolean(ADMIN_USER_ID),
    tamanho: ADMIN_USER_ID.length,
    tamanhoAposTrim: ADMIN_USER_ID_CLEAN.length,
    formatoUUID: UUID_REGEX.test(ADMIN_USER_ID_CLEAN)
  });

  throw new Error("ADMIN_USER_ID inválido.");
}

// ======================================================
// 2. CLIENTES SUPABASE
// ======================================================

// Cliente público: login e cadastro.

const supabasePublic = createClient(
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
      detectSessionInUrl: false
    }
  }
);

// Cliente administrativo: somente operações internas.
// NUNCA enviar essa chave ao frontend.

const supabaseAdmin = createClient(
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
      detectSessionInUrl: false
    }
  }
);

// Cliente individual de cada usuário.
// As operações financeiras respeitam as políticas RLS.

function userClient(token) {
  return createClient(
    SUPABASE_URL,
    SUPABASE_ANON_KEY,
    {
      global: {
        headers: {
          Authorization: `Bearer ${token}`
        }
      },
      auth: {
        autoRefreshToken: false,
        persistSession: false,
        detectSessionInUrl: false
      }
    }
  );
}

// ======================================================
// 3. CORS
// ======================================================

const allowedOrigins = (CORS_ORIGINS || "")
  .split(",")
  .map(origin => origin.trim())
  .filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    // Requisições sem Origin podem ser chamadas
    // por ferramentas de API e serviços servidor-servidor.

    if (!origin) {
      return callback(null, true);
    }

    if (allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origem não autorizada."));
  },
  methods: [
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS"
  ],
  allowedHeaders: [
    "Content-Type",
    "Authorization"
  ],
  credentials: false,
  optionsSuccessStatus: 204
}));

// ======================================================
// 4. SEGURANÇA
// ======================================================

app.use(helmet());

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 200,
  standardHeaders: "draft-8",
  legacyHeaders: false
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

// ======================================================
// 5. VALIDAÇÃO COM ZOD
// ======================================================

const registerSchema = z.object({
  full_name: z.string().trim().min(3).max(100),
  email: z.string().trim().email().max(254),
  password: z.string()
    .min(10)
    .max(72)
    .regex(/[A-Z]/, "Use uma letra maiúscula.")
    .regex(/[a-z]/, "Use uma letra minúscula.")
    .regex(/[0-9]/, "Use um número.")
    .regex(/[^A-Za-z0-9]/, "Use um caractere especial."),
  confirm_password: z.string()
}).refine(
  data => data.password === data.confirm_password,
  {
    message: "As senhas não coincidem.",
    path: ["confirm_password"]
  }
);

const loginSchema = z.object({
  email: z.string().trim().email(),
  password: z.string().min(1).max(72)
});

const transactionSchema = z.object({
  description: z.string().trim().min(2).max(200),
  amount: z.number().positive().finite(),
  type: z.enum(["income", "expense"]),
  category: z.string().trim().min(2).max(80),
  transaction_date: z.string().date()
});

const roleSchema = z.object({
  role: z.enum(["user", "admin"])
});

function validate(schema, data) {
  const result = schema.safeParse(data);

  if (!result.success) {
    const error = new Error("Dados inválidos.");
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
// 6. AUTENTICAÇÃO JWT
// ======================================================

async function authenticate(req, res, next) {
  try {
    const authorization = req.headers.authorization;

    if (!authorization?.startsWith("Bearer ")) {
      return res.status(401).json({
        error: "Autenticação necessária."
      });
    }

    const token = authorization.slice(7).trim();

    if (!token) {
      return res.status(401).json({
        error: "Token não informado."
      });
    }

    // O Supabase Auth valida a assinatura, a validade
    // e a identidade associada ao token.

    const {
      data: { user },
      error: authError
    } = await supabasePublic.auth.getUser(token);

    if (authError || !user) {
      return res.status(401).json({
        error: "Token inválido ou expirado."
      });
    }

    // Consulta confiável do perfil no servidor.

    const { data: profile, error: profileError } =
      await supabaseAdmin
        .from("profiles")
        .select("id, full_name, email, role, is_protected")
        .eq("id", user.id)
        .single();

    if (profileError || !profile) {
      return res.status(403).json({
        error: "Perfil não encontrado."
      });
    }

    const protectedAdmin = user.id === ADMIN_USER_ID;

    if (
      protectedAdmin &&
      (profile.role !== "admin" || !profile.is_protected)
    ) {
      return res.status(403).json({
        error: "Administrador principal não configurado corretamente."
      });
    }

    req.user = {
      id: user.id,
      email: user.email,
      full_name: profile.full_name,
      role: profile.role,
      isProtected: protectedAdmin
    };

    req.token = token;
    req.db = userClient(token);

    next();

  } catch (error) {
    next(error);
  }
}

// ======================================================
// 7. AUTORIZAÇÃO
// ======================================================

function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") {
    return res.status(403).json({
      error: "Acesso exclusivo para administradores."
    });
  }

  next();
}

// ======================================================
// 8. ROTA INICIAL
// ======================================================

app.get("/", (req, res) => {
  res.json({
    name: "Sistema Financeiro API",
    status: "online",
    version: "1.0.0",
    message: "Backend funcionando."
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    service: "financeiro-backend"
  });
});

// ======================================================
// 9. AUTENTICAÇÃO
// ======================================================

// CADASTRO

app.post(
  "/api/auth/register",
  authLimiter,
  async (req, res, next) => {
    try {
      const data = validate(registerSchema, req.body);

      // role e is_protected não são aceitos do cliente.
      // A trigger do banco deverá criar role = user.

      const { data: result, error } =
        await supabasePublic.auth.signUp({
          email: data.email,
          password: data.password,
          options: {
            data: {
              full_name: data.full_name
            }
          }
        });

      if (error) {
        return res.status(400).json({
          error: error.message
        });
      }

      return res.status(201).json({
        message: result.session
          ? "Cadastro realizado."
          : "Cadastro realizado. Confirme seu e-mail.",
        user: result.user
          ? {
              id: result.user.id,
              email: result.user.email
            }
          : null,
        session: result.session
          ? {
              access_token: result.session.access_token,
              refresh_token: result.session.refresh_token,
              expires_at: result.session.expires_at
            }
          : null
      });

    } catch (error) {
      next(error);
    }
  }
);

// LOGIN

app.post(
  "/api/auth/login",
  authLimiter,
  async (req, res, next) => {
    try {
      const data = validate(loginSchema, req.body);

      const { data: result, error } =
        await supabasePublic.auth.signInWithPassword({
          email: data.email,
          password: data.password
        });

      if (error || !result.session) {
        return res.status(401).json({
          error: "E-mail ou senha inválidos. Verifique também a confirmação do e-mail."
        });
      }

      const { data: profile, error: profileError } =
        await supabaseAdmin
          .from("profiles")
          .select("id, full_name, email, role, is_protected")
          .eq("id", result.user.id)
          .single();

      if (profileError || !profile) {
        return res.status(403).json({
          error: "Perfil não encontrado."
        });
      }

      if (
        result.user.id === ADMIN_USER_ID &&
        (profile.role !== "admin" || !profile.is_protected)
      ) {
        return res.status(403).json({
          error: "Configuração do administrador principal inválida."
        });
      }

      return res.json({
        message: "Login realizado com sucesso.",
        access_token: result.session.access_token,
        refresh_token: result.session.refresh_token,
        expires_at: result.session.expires_at,
        user: {
          id: profile.id,
          full_name: profile.full_name,
          email: profile.email,
          role: profile.role,
          is_protected: profile.id === ADMIN_USER_ID
        }
      });

    } catch (error) {
      next(error);
    }
  }
);

// LOGOUT

app.post(
  "/api/auth/logout",
  authenticate,
  async (req, res, next) => {
    try {
      const { error } =
        await supabaseAdmin.auth.admin.signOut(
          req.token,
          "local"
        );

      if (error) {
        return res.status(400).json({
          error: "Não foi possível encerrar a sessão."
        });
      }

      return res.json({
        message: "Sessão encerrada. Descarte os tokens no cliente."
      });

    } catch (error) {
      next(error);
    }
  }
);

// USUÁRIO AUTENTICADO

app.get("/api/auth/me", authenticate, (req, res) => {
  res.json({
    user: req.user
  });
});

// ======================================================
// 10. TRANSAÇÕES
// ======================================================

// LISTAR

app.get(
  "/api/transactions",
  authenticate,
  async (req, res, next) => {
    try {
      const page = Math.max(1, Number(req.query.page) || 1);
      const limit = Math.min(
        100,
        Math.max(1, Number(req.query.limit) || 20)
      );

      const offset = (page - 1) * limit;

      let query = req.db
        .from("transactions")
        .select("*", { count: "exact" })
        .eq("user_id", req.user.id);

      if (["income", "expense"].includes(req.query.type)) {
        query = query.eq("type", req.query.type);
      }

      if (req.query.category) {
        query = query.eq("category", String(req.query.category));
      }

      if (req.query.from) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(req.query.from)) {
          return res.status(400).json({
            error: "Data inicial inválida."
          });
        }

        query = query.gte("transaction_date", req.query.from);
      }

      if (req.query.to) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(req.query.to)) {
          return res.status(400).json({
            error: "Data final inválida."
          });
        }

        query = query.lte("transaction_date", req.query.to);
      }

      const { data, error, count } = await query
        .order("transaction_date", { ascending: false })
        .range(offset, offset + limit - 1);

      if (error) throw error;

      return res.json({
        transactions: data,
        pagination: {
          page,
          limit,
          total: count,
          pages: Math.ceil((count || 0) / limit)
        }
      });

    } catch (error) {
      next(error);
    }
  }
);

// CONSULTAR UMA TRANSAÇÃO

app.get(
  "/api/transactions/:id",
  authenticate,
  async (req, res, next) => {
    try {
      if (!validUUID(req.params.id)) {
        return res.status(400).json({
          error: "ID inválido."
        });
      }

      const { data, error } = await req.db
        .from("transactions")
        .select("*")
        .eq("id", req.params.id)
        .eq("user_id", req.user.id)
        .single();

      if (error || !data) {
        return res.status(404).json({
          error: "Transação não encontrada."
        });
      }

      return res.json({ transaction: data });

    } catch (error) {
      next(error);
    }
  }
);

// CRIAR

app.post(
  "/api/transactions",
  authenticate,
  async (req, res, next) => {
    try {
      const data = validate(transactionSchema, req.body);

      const { data: transaction, error } = await req.db
        .from("transactions")
        .insert({
          ...data,
          user_id: req.user.id
        })
        .select()
        .single();

      if (error) throw error;

      return res.status(201).json({
        message: "Transação criada.",
        transaction
      });

    } catch (error) {
      next(error);
    }
  }
);

// EDITAR

app.put(
  "/api/transactions/:id",
  authenticate,
  async (req, res, next) => {
    try {
      if (!validUUID(req.params.id)) {
        return res.status(400).json({
          error: "ID inválido."
        });
      }

      const data = validate(
        transactionSchema.partial(),
        req.body
      );

      if (Object.keys(data).length === 0) {
        return res.status(400).json({
          error: "Informe pelo menos um campo."
        });
      }

      const { data: transaction, error } = await req.db
        .from("transactions")
        .update(data)
        .eq("id", req.params.id)
        .eq("user_id", req.user.id)
        .select()
        .maybeSingle();

      if (error) throw error;

      if (!transaction) {
        return res.status(404).json({
          error: "Transação não encontrada."
        });
      }

      return res.json({
        message: "Transação atualizada.",
        transaction
      });

    } catch (error) {
      next(error);
    }
  }
);

// EXCLUIR

app.delete(
  "/api/transactions/:id",
  authenticate,
  async (req, res, next) => {
    try {
      if (!validUUID(req.params.id)) {
        return res.status(400).json({
          error: "ID inválido."
        });
      }

      const { data, error } = await req.db
        .from("transactions")
        .delete()
        .eq("id", req.params.id)
        .eq("user_id", req.user.id)
        .select("id")
        .maybeSingle();

      if (error) throw error;

      if (!data) {
        return res.status(404).json({
          error: "Transação não encontrada."
        });
      }

      return res.json({
        message: "Transação excluída."
      });

    } catch (error) {
      next(error);
    }
  }
);

// ======================================================
// 11. DASHBOARD FINANCEIRA
// ======================================================

app.get(
  "/api/dashboard/summary",
  authenticate,
  async (req, res, next) => {
    try {
      let received = 0;
      let expenses = 0;
      let total = 0;
      let offset = 0;
      const batchSize = 1000;

      // Paginação para não limitar o cálculo
      // às primeiras 1.000 transações.

      while (true) {
        const { data, error } = await req.db
          .from("transactions")
          .select("amount, type")
          .eq("user_id", req.user.id)
          .range(offset, offset + batchSize - 1);

        if (error) throw error;

        for (const item of data) {
          const amount = Number(item.amount);

          if (item.type === "income") {
            received += amount;
          } else if (item.type === "expense") {
            expenses += amount;
          }
        }

        total += data.length;

        if (data.length < batchSize) break;

        offset += batchSize;
      }

      received = Number(received.toFixed(2));
      expenses = Number(expenses.toFixed(2));

      return res.json({
        received,
        expenses,
        balance: Number((received - expenses).toFixed(2)),
        transactions_count: total
      });

    } catch (error) {
      next(error);
    }
  }
);

// ======================================================
// 12. ADMINISTRAÇÃO
// ======================================================

// TODAS AS ROTAS ABAIXO EXIGEM ADMINISTRADOR.

const adminRouter = express.Router();

adminRouter.use(authenticate);
adminRouter.use(requireAdmin);

// LISTAR USUÁRIOS

adminRouter.get("/users", async (req, res, next) => {
  try {
    const page = Math.max(1, Number(req.query.page) || 1);
    const limit = Math.min(
      100,
      Math.max(1, Number(req.query.limit) || 20)
    );

    const from = (page - 1) * limit;

    const { data, error, count } = await supabaseAdmin
      .from("profiles")
      .select(
        "id, full_name, email, role, is_protected, created_at",
        { count: "exact" }
      )
      .order("created_at", { ascending: false })
      .range(from, from + limit - 1);

    if (error) throw error;

    return res.json({
      users: data.map(user => ({
        ...user,
        is_protected: user.id === ADMIN_USER_ID
      })),
      pagination: {
        page,
        limit,
        total: count,
        pages: Math.ceil((count || 0) / limit)
      }
    });

  } catch (error) {
    next(error);
  }
});

// CONSULTAR USUÁRIO

adminRouter.get("/users/:id", async (req, res, next) => {
  try {
    const id = req.params.id;

    if (!validUUID(id)) {
      return res.status(400).json({
        error: "ID inválido."
      });
    }

    const { data: user, error } = await supabaseAdmin
      .from("profiles")
      .select(
        "id, full_name, email, role, is_protected, created_at"
      )
      .eq("id", id)
      .maybeSingle();

    if (error) throw error;

    if (!user) {
      return res.status(404).json({
        error: "Usuário não encontrado."
      });
    }

    const { count, error: countError } = await supabaseAdmin
      .from("transactions")
      .select("id", { count: "exact", head: true })
      .eq("user_id", id);

    if (countError) throw countError;

    return res.json({
      user: {
        ...user,
        is_protected: user.id === ADMIN_USER_ID,
        transactions_count: count
      }
    });

  } catch (error) {
    next(error);
  }
});

// ALTERAR FUNÇÃO

adminRouter.patch(
  "/users/:id/role",
  async (req, res, next) => {
    try {
      const id = req.params.id;

      if (!validUUID(id)) {
        return res.status(400).json({
          error: "ID inválido."
        });
      }

      const data = validate(roleSchema, req.body);

      if (id === ADMIN_USER_ID) {
        return res.status(403).json({
          error: "O administrador principal é protegido."
        });
      }

      const { data: target, error: targetError } =
        await supabaseAdmin
          .from("profiles")
          .select("id, role")
          .eq("id", id)
          .maybeSingle();

      if (targetError) throw targetError;

      if (!target) {
        return res.status(404).json({
          error: "Usuário não encontrado."
        });
      }

      const { data: updated, error } = await supabaseAdmin
        .from("profiles")
        .update({
          role: data.role,
          updated_at: new Date().toISOString()
        })
        .eq("id", id)
        .eq("is_protected", false)
        .select("id, full_name, email, role")
        .maybeSingle();

      if (error) throw error;

      if (!updated) {
        return res.status(403).json({
          error: "Não foi possível alterar este usuário."
        });
      }

      return res.json({
        message: "Função atualizada.",
        user: updated
      });

    } catch (error) {
      next(error);
    }
  }
);

// EXCLUIR USUÁRIO COMUM

adminRouter.delete(
  "/users/:id",
  async (req, res, next) => {
    try {
      const id = req.params.id;

      if (!validUUID(id)) {
        return res.status(400).json({
          error: "ID inválido."
        });
      }

      if (id === ADMIN_USER_ID) {
        return res.status(403).json({
          error: "O administrador principal não pode ser removido."
        });
      }

      const { data: target, error: targetError } =
        await supabaseAdmin
          .from("profiles")
          .select("id, role, is_protected")
          .eq("id", id)
          .maybeSingle();

      if (targetError) throw targetError;

      if (!target) {
        return res.status(404).json({
          error: "Usuário não encontrado."
        });
      }

      if (target.role !== "user" || target.is_protected) {
        return res.status(403).json({
          error: "Somente usuários comuns podem ser excluídos."
        });
      }

      // Exclusão pelo Supabase Auth.
      // A integridade do banco deverá estar configurada
      // para tratar os registros relacionados.

      const { error } = await supabaseAdmin.auth.admin.deleteUser(
        id
      );

      if (error) throw error;

      return res.json({
        message: "Usuário excluído com sucesso."
      });

    } catch (error) {
      next(error);
    }
  }
);

app.use("/api/admin", adminRouter);

// ======================================================
// 13. ROTA NÃO ENCONTRADA
// ======================================================

app.use((req, res) => {
  res.status(404).json({
    error: "Rota não encontrada.",
    path: req.path
  });
});

// ======================================================
// 14. TRATAMENTO DE ERROS
// ======================================================

app.use((error, req, res, next) => {
  if (res.headersSent) {
    return next(error);
  }

  const status = error.status || 500;

  if (status >= 500) {
    // Não registrar tokens, senhas ou chaves.
    console.error("Erro interno:", error.message);
  }

  return res.status(status).json({
    error: status >= 500
      ? "Erro interno do servidor."
      : error.message,
    ...(error.details ? { details: error.details } : {})
  });
});

// ======================================================
// 15. INICIALIZAÇÃO E EXPORTAÇÃO
// ======================================================

// A Vercel identifica o Express pelo server.js
// e executa a aplicação como função serverless.

module.exports = app;

// Permite execução local caso seja utilizada futuramente.
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Servidor iniciado na porta ${PORT}`);
  });
}

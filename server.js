const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { Readable } = require('stream');

const app = express();
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET || 'qtdnt-secret-change-me';

app.use(cors());
app.use(express.json({ limit: '5mb' }));

// ====== KẾT NỐI MONGODB & GRIDFS ======
let gfsBucket;
mongoose
  .connect(MONGODB_URI, { dbName: 'qtdnt' })
  .then(() => {
    console.log('Đã kết nối MongoDB (db: qtdnt)');
    gfsBucket = new mongoose.mongo.GridFSBucket(mongoose.connection.db, {
      bucketName: 'uploads',
    });
  })
  .catch((err) => {
    console.error('Lỗi kết nối MongoDB:', err.message);
  });

// ====== SCHEMAS ======
const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true, trim: true },
    displayName: { type: String, required: true, trim: true },
    passwordHash: { type: String, required: true },
    role: { type: String, default: 'member' },
    lastNotificationsReadAt: { type: Date, default: null },
      accessStatus: { type: String, enum: ['none', 'pending', 'approved'], default: 'none' },
  accessRequestedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

const documentSchema = new mongoose.Schema(
  {
    title: { type: String, required: true },
    subject: { type: String, default: 'Chung' },
    description: { type: String, default: '' },
    filename: { type: String, required: true },
    contentType: { type: String, default: 'application/octet-stream' },
    size: { type: Number, default: 0 },
    fileId: { type: mongoose.Schema.Types.ObjectId, required: true },
    uploadedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    uploaderName: { type: String, default: 'Thành viên' },
  },
  { timestamps: true }
);

const questionSchema = new mongoose.Schema(
  {
    question: { type: String, required: true },
    options: [{ type: String, required: true }],
    correctIndex: { type: Number, required: true },
    explanation: { type: String, default: '' },
     image: { type: String, default: '' },
    explanationImage: { type: String, default: '' },
    stemGroup: { type: String, default: '' },
    questionType: { type: String, default: 'mcq' },

  },
  { _id: false }
);

const quizSchema = new mongoose.Schema(
  {
    title: { type: String, required: true },
    subject: { type: String, default: 'Chung' },
    durationMinutes: { type: Number, default: 30 },
    questions: [questionSchema],
    createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    creatorName: { type: String, default: 'Thành viên' },
  },
  { timestamps: true }
);

const attemptSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    displayName: { type: String, required: true },
    quizId: { type: mongoose.Schema.Types.ObjectId, ref: 'Quiz', required: true },
    quizTitle: { type: String, required: true },
    mode: { type: String, enum: ['practice', 'exam'], default: 'practice' },
    score: { type: Number, required: true },
    correctCount: { type: Number, required: true },
    totalQuestions: { type: Number, required: true },
    durationSeconds: { type: Number, default: 0 },
  },
  { timestamps: true }
);

const commentSchema = new mongoose.Schema(
  {
    quizId: { type: mongoose.Schema.Types.ObjectId, ref: 'Quiz', required: true, index: true },
    questionIndex: { type: Number, required: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    displayName: { type: String, required: true },
    content: { type: String, required: true, trim: true },
  },
  { timestamps: true }
);

const User = mongoose.model('User', userSchema);
const Document = mongoose.model('Document', documentSchema);
const Quiz = mongoose.model('Quiz', quizSchema);
const Attempt = mongoose.model('Attempt', attemptSchema);
const Comment = mongoose.model('Comment', commentSchema);

// ====== MÃ HÓA MẬT KHẨU (SCRYPT) ======
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, key] = storedHash.split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  return keyBuf.length === derived.length && crypto.timingSafeEqual(keyBuf, derived);
}

// ====== MIDDLEWARE XÁC THỰC JWT ======
function authRequired(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Vui lòng đăng nhập.' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Phiên đăng nhập hết hạn hoặc không hợp lệ.' });
  }
}

// ====== UPLOAD MULTER (TỐI ĐA 10 MB) ======
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 },
});

// ====== HEALTH CHECK ======
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'QUYẾT TÂM ĐỖ NỘI TRÚ API' });
});

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    dbState: mongoose.connection.readyState,
  });
});

// ====== AUTH ======
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, displayName, password } = req.body || {};
    if (!username || !password || password.length < 4) {
      return res.status(400).json({ error: 'Tên đăng nhập và mật khẩu (>= 4 ký tự) là bắt buộc.' });
    }
    const cleanUser = username.trim().toLowerCase();
    const exists = await User.findOne({ username: cleanUser });
    if (exists) return res.status(409).json({ error: 'Tên đăng nhập đã tồn tại.' });

    const user = await User.create({
      username: cleanUser,
      displayName: (displayName || username).trim(),
      passwordHash: hashPassword(password),
    });

    const token = jwt.sign(
      { id: user._id, username: user.username, displayName: user.displayName, role: user.role },
      JWT_SECRET,
      { expiresIn: '30d' }
    );
    res.status(201).json({
      token,
      user: { id: user._id, username: user.username, displayName: user.displayName, role: user.role },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const cleanUser = (username || '').trim().toLowerCase();
    const user = await User.findOne({ username: cleanUser });
    if (!user || !verifyPassword(password || '', user.passwordHash)) {
      return res.status(401).json({ error: 'Sai tên đăng nhập hoặc mật khẩu.' });
    }
    const token = jwt.sign(
      { id: user._id, username: user.username, displayName: user.displayName, role: user.role },
      JWT_SECRET,
      { expiresIn: '30d' }
    );
    res.json({
      token,
      user: { id: user._id, username: user.username, displayName: user.displayName, role: user.role },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/auth/me', authRequired, (req, res) => {
  res.json({ user: req.user });
});

// ====== TRANG CÁ NHÂN & THÔNG BÁO ======
app.get('/api/profile', authRequired, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-passwordHash').lean();
    if (!user) return res.status(404).json({ error: 'Không tìm thấy tài khoản.' });

    const myQuizzes = await Quiz.find({
      $or: [{ createdBy: req.user.id }, { creatorName: req.user.displayName }],
    })
      .sort({ createdAt: -1 })
      .lean();

    const myDocs = await Document.find({ uploadedBy: req.user.id })
      .sort({ createdAt: -1 })
      .lean();

    const myAttempts = await Attempt.find({ userId: req.user.id })
      .sort({ createdAt: -1 })
      .limit(50)
      .lean();

    const totalAttempts = myAttempts.length;
    const avgScore = totalAttempts
      ? Number((myAttempts.reduce((sum, a) => sum + (Number(a.score) || 0), 0) / totalAttempts).toFixed(2))
      : 0;
    const bestScore = totalAttempts
      ? Math.max(...myAttempts.map((a) => Number(a.score) || 0))
      : 0;
    const totalCorrect = myAttempts.reduce((sum, a) => sum + (Number(a.correctCount) || 0), 0);

    res.json({
      user: {
        id: user._id,
        username: user.username,
        displayName: user.displayName,
        role: user.role,
        createdAt: user.createdAt,
      },
      stats: {
        totalQuizzes: myQuizzes.length,
        totalDocs: myDocs.length,
        totalAttempts,
        avgScore,
        bestScore,
        totalCorrect,
      },
      myQuizzes,
      myDocs,
      myAttempts,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/notifications', authRequired, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('lastNotificationsReadAt').lean();
    const lastRead = user && user.lastNotificationsReadAt ? new Date(user.lastNotificationsReadAt) : new Date(0);

    const myQuizzes = await Quiz.find({
      $or: [{ createdBy: req.user.id }, { creatorName: req.user.displayName }],
    })
      .select('_id title')
      .lean();

    if (!myQuizzes.length) {
      return res.json({ notifications: [], unreadCount: 0 });
    }

    const quizTitleMap = new Map(myQuizzes.map((q) => [String(q._id), q.title]));
    const quizIds = myQuizzes.map((q) => q._id);

    const comments = await Comment.find({
      quizId: { $in: quizIds },
      userId: { $ne: req.user.id },
    })
      .sort({ createdAt: -1 })
      .limit(40)
      .lean();

    const notifications = comments.map((c) => ({
      _id: c._id,
      quizId: c.quizId,
      quizTitle: quizTitleMap.get(String(c.quizId)) || 'Đề thi',
      questionIndex: c.questionIndex,
      displayName: c.displayName,
      content: c.content,
      createdAt: c.createdAt,
      isRead: new Date(c.createdAt) <= lastRead,
    }));

    const unreadCount = notifications.filter((n) => !n.isRead).length;
    res.json({ notifications, unreadCount });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/notifications/read', authRequired, async (req, res) => {
  try {
    await User.findByIdAndUpdate(req.user.id, { lastNotificationsReadAt: new Date() });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ====== TÀI LIỆU (GRIDFS) ======
app.get('/api/documents', async (req, res) => {
  try {
    const docs = await Document.find().sort({ createdAt: -1 }).lean();
    res.json({ documents: docs });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/documents', authRequired, upload.single('file'), async (req, res) => {
  try {
    if (!gfsBucket) return res.status(503).json({ error: 'Kho lưu trữ chưa sẵn sàng.' });
    if (!req.file) return res.status(400).json({ error: 'Chưa chọn tệp tải lên.' });

    const { title, subject, description } = req.body || {};
    const uploadStream = gfsBucket.openUploadStream(req.file.originalname, {
      contentType: req.file.mimetype,
    });

    await new Promise((resolve, reject) => {
      Readable.from(req.file.buffer)
        .pipe(uploadStream)
        .on('error', reject)
        .on('finish', resolve);
    });

    const doc = await Document.create({
      title: (title || req.file.originalname).trim(),
      subject: (subject || 'Chung').trim(),
      description: (description || '').trim(),
      filename: req.file.originalname,
      contentType: req.file.mimetype,
      size: req.file.size,
      fileId: uploadStream.id,
      uploadedBy: req.user.id,
      uploaderName: req.user.displayName,
    });

    res.status(201).json({ document: doc });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/documents/:id/download', async (req, res) => {
  try {
    if (!gfsBucket) return res.status(503).json({ error: 'Kho lưu trữ chưa sẵn sàng.' });
    const doc = await Document.findById(req.params.id);
    if (!doc) return res.status(404).json({ error: 'Không tìm thấy tài liệu.' });

    res.setHeader('Content-Type', doc.contentType || 'application/octet-stream');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename*=UTF-8''${encodeURIComponent(doc.filename)}`
    );
    gfsBucket.openDownloadStream(doc.fileId).pipe(res);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/documents/:id', authRequired, async (req, res) => {
  try {
    const doc = await Document.findById(req.params.id);
    if (!doc) return res.status(404).json({ error: 'Không tìm thấy tài liệu.' });
    if (String(doc.uploadedBy) !== String(req.user.id) && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Bạn không có quyền xóa tài liệu này.' });
    }
    if (gfsBucket && doc.fileId) {
      await gfsBucket.delete(doc.fileId).catch(() => {});
    }
    await doc.deleteOne();
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ====== ĐỀ THI / QUIZ ======
app.get('/api/quizzes', async (req, res) => {
  try {
    const quizzes = await Quiz.find().sort({ createdAt: -1 }).lean();
    res.json({ quizzes });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
app.delete('/api/quizzes/:id', authRequired, async (req, res) => {
  try {
    const quiz = await Quiz.findById(req.params.id);
    if (!quiz) return res.status(404).json({ error: 'Không tìm thấy bài thi.' });

    const me = await User.findById(req.user.id || req.user._id || req.user.userId).lean();
    const myId = String((me && me._id) || req.user.id || req.user._id || req.user.userId || '');
    const isAdmin = isUserAdmin(req.user) || isUserAdmin(me);
    const isOwner =
      (quiz.createdBy && String(quiz.createdBy) === myId) ||
      (quiz.creatorId && String(quiz.creatorId) === myId) ||
      (quiz.userId && String(quiz.userId) === myId);

    if (!isAdmin && !isOwner) {
      return res.status(403).json({ error: 'Bạn không có quyền xóa bài thi này.' });
    }

    await Quiz.findByIdAndDelete(req.params.id);
    res.json({ message: 'Đã xóa bài thi.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/quizzes/:id', authRequired, async (req, res) => {
  try {
    const quiz = await Quiz.findById(req.params.id);
    if (!quiz) return res.status(404).json({ error: 'Không tìm thấy bài thi.' });

    const me = await User.findById(req.user.id || req.user._id || req.user.userId).lean();
    const myId = String((me && me._id) || req.user.id || req.user._id || req.user.userId || '');
    const isAdmin = isUserAdmin(req.user) || isUserAdmin(me);
    const isOwner =
      (quiz.createdBy && String(quiz.createdBy) === myId) ||
      (quiz.creatorId && String(quiz.creatorId) === myId) ||
      (quiz.userId && String(quiz.userId) === myId);

    if (!isAdmin && !isOwner) {
      return res.status(403).json({ error: 'Bạn không có quyền chỉnh sửa bài thi này.' });
    }

    const { title, subject, durationMinutes, questions } = req.body || {};
    if (title !== undefined) quiz.title = title;
    if (subject !== undefined) quiz.subject = subject;
    if (durationMinutes !== undefined) quiz.durationMinutes = durationMinutes;
    if (Array.isArray(questions)) quiz.questions = questions;

    await quiz.save();
    res.json({ message: 'Đã cập nhật bài thi.', quiz });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/quizzes/:id', authRequired, async (req, res) => {
  try {
    const me = await User.findById(req.user.id || req.user._id || req.user.userId).lean();
    if (!me) return res.status(401).json({ error: 'Vui lòng đăng nhập.' });
    if (!isUserAdmin(req.user) && !isUserAdmin(me) && me.accessStatus !== 'approved') {
      return res.status(403).json({ error: 'Tài khoản chưa được quản trị viên cấp quyền sử dụng tài liệu.' });
    }
    const quiz = await Quiz.findById(req.params.id).lean();
    if (!quiz) return res.status(404).json({ error: 'Không tìm thấy đề thi.' });
    res.json({ quiz });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
 

app.post('/api/quizzes', authRequired, async (req, res) => {
  try {
    const { title, subject, durationMinutes, questions } = req.body || {};
    if (!title || !Array.isArray(questions) || questions.length === 0) {
      return res.status(400).json({ error: 'Cần tiêu đề đề thi và ít nhất 1 câu hỏi.' });
    }
    const quiz = await Quiz.create({
      title: title.trim(),
      subject: (subject || 'Chung').trim(),
      durationMinutes: Number(durationMinutes) || 30,
      questions,
      createdBy: req.user.id,
      creatorName: req.user.displayName,
    });
    res.status(201).json({ quiz });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
app.post("/api/ai/parse-quiz", async (req, res) => {
  try {
    const { rawText } = req.body || {};
    if (!rawText || !String(rawText).trim()) {
      return res.status(400).json({ message: "Thiếu nội dung đề (rawText)." });
    }

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      return res.status(500).json({ message: "Chưa cấu hình GEMINI_API_KEY trên Render." });
    }

    const prompt = `Bạn là trợ lý tách đề trắc nghiệm Y khoa. Hãy đọc văn bản đề dưới đây và trích xuất TOÀN BỘ câu hỏi thành một mảng JSON hợp lệ (chỉ trả về JSON thuần, không bọc \`\`\`json hay giải thích thêm).

Quy tắc mỗi phần tử JSON:
{
  "stemGroup": "Nội dung tình huống/bệnh án chung nếu câu hỏi thuộc Case/Ca lâm sàng/Tình huống (ví dụ: 'Case 1. Sản phụ 25 tuổi...'). Để chuỗi rỗng '' nếu là câu rời.",
  "questionType": "tf" nếu là câu Đúng/Sai, hoặc "mcq" nếu là trắc nghiệm thường,
  "question": "Nội dung câu hỏi (nếu câu Đúng/Sai có câu dẫn chung thì gộp ngắn gọn hoặc đặt ở stemGroup)",
  "options": ["Phương án A", "Phương án B", ...] (nếu câu Đúng/Sai thì đúng ["Đúng", "Sai"]),
  "correctIndex": số nguyên 0=A, 1=B, 2=C, 3=D (nếu đề không ghi đáp án thì để 0),
  "explanation": "Lời giải thích nếu đề có, không có thì để ''"
}

Lưu ý:
- Với phần ĐÚNG - SAI có nhiều ý dưới 1 câu dẫn, tách MỖI ý thành 1 phần tử riêng có questionType = "tf" và options = ["Đúng", "Sai"].
- Với câu Case/Tình huống lâm sàng, gắn nguyên văn đoạn bệnh án vào stemGroup của TẤT CẢ các câu hỏi thuộc Case đó.
- Không bỏ sót câu hỏi nào.

Văn bản đề:
${String(rawText).slice(0, 60000)}`;

    const response = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${apiKey}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            temperature: 0.1,
            responseMimeType: "application/json"
          }
        })
      }
    );

    const data = await response.json();
    if (!response.ok) {
      return res.status(response.status).json({
        message: data?.error?.message || "Lỗi khi gọi Gemini API."
      });
    }

    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text || "[]";
    const cleaned = text.replace(/^```json\s*/i, "").replace(/```$/i, "").trim();
    const questions = JSON.parse(cleaned);

    if (!Array.isArray(questions)) {
      return res.status(500).json({ message: "AI trả về sai định dạng mảng." });
    }

    res.json({ questions });
  } catch (err) {
    console.error("AI parse error:", err);
    res.status(500).json({ message: err.message || "Lỗi tách đề bằng AI." });
  }
});
// Cập nhật đề thi (chỉ người đăng hoặc admin)
app.put('', authRequired, async (req, res) => {
  try {
    const quiz = await Quiz.findById(req.params.id);
    if (!quiz) return res.status(404).json({ error: 'Không tìm thấy đề thi.' });

    const isOwner = quiz.createdBy
      ? String(quiz.createdBy) === String(req.user.id)
      : quiz.creatorName === req.user.displayName;

    if (!isOwner && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Chỉ người đăng đề mới có quyền chỉnh sửa.' });
    }

    const { title, subject, durationMinutes, questions } = req.body || {};
    if (title) quiz.title = String(title).trim();
    if (subject) quiz.subject = String(subject).trim();
    if (durationMinutes) quiz.durationMinutes = Number(durationMinutes) || quiz.durationMinutes;
    if (Array.isArray(questions) && questions.length > 0) {
      quiz.questions = questions.map((q) => ({
        question: String(q.question || '').trim(),
        options: Array.isArray(q.options) ? q.options.map((o) => String(o || '').trim()) : [],
        correctIndex: Number.isFinite(Number(q.correctIndex)) ? Number(q.correctIndex) : 0,
        explanation: String(q.explanation || '').trim(),
             image: String(q.image || ''),
        explanationImage: String(q.explanationImage || ''),
                stemGroup: String(q.stemGroup || '').trim(),
        questionType: q.questionType === 'tf' ? 'tf' : 'mcq',

        stemGroup: String(q.stemGroup || '').trim(),
        questionType: q.questionType === 'tf' ? 'tf' : 'mcq',

      }));
    }

    await quiz.save();
    res.json({ ok: true, quiz });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Xóa đề thi (chỉ người đăng hoặc admin)
app.delete('', authRequired, async (req, res) => {
  try {
    const quiz = await Quiz.findById(req.params.id);
    if (!quiz) return res.status(404).json({ error: 'Không tìm thấy đề thi.' });

    const isOwner = quiz.createdBy
      ? String(quiz.createdBy) === String(req.user.id)
      : quiz.creatorName === req.user.displayName;

    if (!isOwner && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Chỉ người đăng đề mới có quyền xóa.' });
    }

    await Comment.deleteMany({ quizId: quiz._id });
    await quiz.deleteOne();
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ====== GÓP Ý / COMMENT TỪNG CÂU HỎI ======
app.get('/comments', async (req, res) => {
  try {
    const comments = await Comment.find({ quizId: req.params.id })
      .sort({ createdAt: 1 })
      .lean();
    res.json({ comments });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/quizzes/:id/comments', authRequired, async (req, res) => {
  try {
    const { questionIndex, content } = req.body || {};
    const qIdx = Number(questionIndex);
    const text = String(content || '').trim();
    if (!Number.isInteger(qIdx) || qIdx < 0) {
      return res.status(400).json({ error: 'Số thứ tự câu hỏi không hợp lệ.' });
    }
    if (!text) {
      return res.status(400).json({ error: 'Vui lòng nhập nội dung góp ý.' });
    }
    const quiz = await Quiz.findById(req.params.id).lean();
    if (!quiz) return res.status(404).json({ error: 'Không tìm thấy đề thi.' });

    const comment = await Comment.create({
      quizId: quiz._id,
      questionIndex: qIdx,
      userId: req.user.id,
      displayName: req.user.displayName,
      content: text,
    });
    res.status(201).json({ comment });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/comments/:commentId', authRequired, async (req, res) => {
  try {
    const comment = await Comment.findById(req.params.commentId);
    if (!comment) return res.status(404).json({ error: 'Không tìm thấy góp ý.' });

    const quiz = await Quiz.findById(comment.quizId).lean();
    const isCommentAuthor = String(comment.userId) === String(req.user.id);
    const isQuizOwner = quiz && (quiz.createdBy
      ? String(quiz.createdBy) === String(req.user.id)
      : quiz.creatorName === req.user.displayName);

    if (!isCommentAuthor && !isQuizOwner && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Bạn không có quyền xóa góp ý này.' });
    }

    await comment.deleteOne();
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ====== LỊCH SỬ LÀM BÀI & BẢNG XẾP HẠNG ======
app.post('/api/attempts', authRequired, async (req, res) => {
  try {
    const { quizId, mode, correctCount, totalQuestions, durationSeconds } = req.body || {};
    const quiz = await Quiz.findById(quizId).lean();
    if (!quiz) return res.status(404).json({ error: 'Không tìm thấy đề thi.' });

    const total = Number(totalQuestions) || quiz.questions.length || 1;
    const correct = Number(correctCount) || 0;
    const score = Number(((correct / total) * 10).toFixed(2));

    const attempt = await Attempt.create({
      userId: req.user.id,
      displayName: req.user.displayName,
      quizId: quiz._id,
      quizTitle: quiz.title,
      mode: mode === 'exam' ? 'exam' : 'practice',
      score,
      correctCount: correct,
      totalQuestions: total,
      durationSeconds: Number(durationSeconds) || 0,
    });
    res.status(201).json({ attempt });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/attempts', authRequired, async (req, res) => {
  try {
    const attempts = await Attempt.find({ userId: req.user.id })
      .sort({ createdAt: -1 })
      .limit(50)
      .lean();
    res.json({ attempts });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/leaderboard', async (req, res) => {
  try {
    const leaders = await Attempt.aggregate([
      {
        $group: {
          _id: '$userId',
          displayName: { $first: '$displayName' },
          totalAttempts: { $sum: 1 },
          avgScore: { $avg: '$score' },
          bestScore: { $max: '$score' },
          totalCorrect: { $sum: '$correctCount' },
        },
      },
      { $sort: { avgScore: -1, totalCorrect: -1 } },
      { $limit: 50 },
    ]);
    res.json({ leaderboard: leaders });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
// --- ẢNH BÌA WEB (CHỈ ADMIN ĐỔI ĐƯỢC) ---
const CoverSetting =
  mongoose.models.Setting ||
  mongoose.model(
    'Setting',
    new mongoose.Schema({
      key: { type: String, unique: true, required: true },
      value: { type: String, default: '' },
      updatedAt: { type: Date, default: Date.now },
    })
  );

app.get('/api/settings/cover', async (req, res) => {
  try {
    const doc = await CoverSetting.findOne({ key: 'topbarCover' });
    res.json({ coverUrl: doc ? doc.value : '' });
  } catch (e) {
    res.status(500).json({ error: 'Không tải được ảnh bìa.' });
  }
});

app.put('/api/settings/cover', express.json({ limit: '5mb' }), async (req, res) => {
  try {
    const authHeader = req.headers.authorization || '';
    const rawToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
    if (!rawToken) return res.status(401).json({ error: 'Bạn chưa đăng nhập.' });

    const decoded = jwt.verify(rawToken, JWT_SECRET);
    const uname = String(decoded.username || '').toLowerCase();
    const isAdmin = decoded.role === 'admin' || uname === 'trinhtiendat';
    if (!isAdmin) return res.status(403).json({ error: 'Chỉ quản trị viên mới đổi được ảnh bìa.' });

    const coverUrl = String(req.body.coverUrl || '');
    await CoverSetting.findOneAndUpdate(
      { key: 'topbarCover' },
      { value: coverUrl, updatedAt: new Date() },
      { upsert: true, new: true }
    );
    res.json({ ok: true, coverUrl });
  } catch (e) {
    res.status(500).json({ error: 'Không lưu được ảnh bìa.' });
  }
});
// --- LƯU TRỮ THƯ MỤC, ĐẾM NGƯỢC & KẾ HOẠCH ---
function getTokenUser(req) {
  const authHeader = req.headers.authorization || '';
  const rawToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  if (!rawToken) return null;
  try {
    return jwt.verify(rawToken, JWT_SECRET);
  } catch (e) {
    return null;
  }
}

function isUserAdmin(decoded) {
  if (!decoded) return false;
  const uname = String(decoded.username || '').toLowerCase();
  return decoded.role === 'admin' || uname === 'trinhtiendat';
}

app.get('/api/app-data/:key', async (req, res) => {
  try {
    const key = String(req.params.key || '');
    const allowedPublic = [
      'folders_quizzes',
      'folders_docs',
      'exam_countdown',
      'shared_plan',
      'shared_plan_comments',
      'site_bio',
      'site_music',
            'site_video',

    ];
    if (key.startsWith('private_plan_')) {
      const decoded = getTokenUser(req);
      if (!decoded) return res.status(401).json({ error: 'Bạn chưa đăng nhập.' });
      const uid = String(decoded.userId || decoded.id || decoded._id || '');
      if (key.replace('private_plan_', '') !== uid) {
        return res.status(403).json({ error: 'Không có quyền xem kế hoạch riêng này.' });
      }
    } else if (!allowedPublic.includes(key)) {
      return res.status(404).json({ error: 'Không tìm thấy dữ liệu.' });
    }
    const doc = await CoverSetting.findOne({ key });
    res.json({ data: doc && doc.value ? JSON.parse(doc.value) : null });
  } catch (e) {
    res.status(500).json({ error: 'Không tải được dữ liệu.' });
  }
});

app.put('/api/app-data/:key', express.json({ limit: '5mb' }), async (req, res) => {
  try {
    const decoded = getTokenUser(req);
    if (!decoded) return res.status(401).json({ error: 'Bạn chưa đăng nhập.' });
    const key = String(req.params.key || '');
    const isAdmin = isUserAdmin(decoded);
    const uid = String(decoded.userId || decoded.id || decoded._id || '');

    if (key === 'exam_countdown' || key === 'shared_plan' || key === 'site_bio' || key === 'site_music' || key === 'site_video') {
      if (!isAdmin) return res.status(403).json({ error: 'Chỉ quản trị viên mới có quyền chỉnh sửa.' });
    } else if (key.startsWith('private_plan_')) {
      if (key.replace('private_plan_', '') !== uid) {
        return res.status(403).json({ error: 'Chỉ chủ tài khoản mới sửa được kế hoạch riêng.' });
      }
    } else if (!['folders_quizzes', 'folders_docs', 'shared_plan_comments'].includes(key)) {
      return res.status(404).json({ error: 'Khóa dữ liệu không hợp lệ.' });
    }

    const payload = JSON.stringify(req.body.data ?? null);
    await CoverSetting.findOneAndUpdate(
      { key },
      { value: payload, updatedAt: new Date() },
      { upsert: true, new: true }
    );
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Không lưu được dữ liệu.' });
  }
});

// ====== CẤP QUYỀN SỬ DỤNG TÀI LIỆU ======
function getJwtUserId(req) {
  return req.user && (req.user.id || req.user._id || req.user.userId);
}

// 1. User bấm "Đăng ký để được sử dụng tài liệu"
app.post('/api/access/request', authRequired, async (req, res) => {
  try {
    const user = await User.findById(getJwtUserId(req));
    if (!user) return res.status(404).json({ error: 'Không tìm thấy tài khoản.' });
if (isUserAdmin(user) || user.accessStatus === 'approved') {
      return res.json({ message: 'Tài khoản đã được cấp quyền.', accessStatus: 'approved' });
    }
    user.accessStatus = 'pending';
    user.accessRequestedAt = new Date();
    await user.save();
    res.json({ message: 'Đã gửi yêu cầu tới quản trị viên.', accessStatus: 'pending' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Admin lấy danh sách user đang chờ duyệt
app.get('/api/admin/access-requests', authRequired, async (req, res) => {
  try {
   if (!isUserAdmin(req.user)) {
      return res.status(403).json({ error: 'Chỉ quản trị viên mới có quyền.' });
    }
    const users = await User.find({ accessStatus: 'pending' })
      .select('username displayName accessStatus accessRequestedAt createdAt')
      .sort({ accessRequestedAt: -1 })
      .lean();
    res.json({ users });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3. Admin bấm Đồng ý ('approve') hoặc Từ chối ('reject')
app.post('/api/admin/access-requests/:targetId', authRequired, async (req, res) => {
  try {
        if (!isUserAdmin(req.user)) {
      return res.status(403).json({ error: 'Chỉ quản trị viên mới có quyền.' });
    }
    const status = req.body.action === 'approve' ? 'approved' : 'none';
    const user = await User.findByIdAndUpdate(
      req.params.targetId,
      { accessStatus: status },
      { new: true }
    ).select('username displayName accessStatus');
    if (!user) return res.status(404).json({ error: 'Không tìm thấy người dùng.' });
    res.json({
      message: status === 'approved' ? 'Đã cấp quyền truy cập.' : 'Đã từ chối yêu cầu.',
      user
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`Server chạy tại cổng ${PORT}`);
});

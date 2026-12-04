const formidable = require('formidable');
const fs = require('fs');

// Matikan bodyParser bawaan Vercel agar formidable bisa memproses multipart/form-data
export const config = {
  api: {
    bodyParser: false,
  },
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method tidak diizinkan' });
  }

  // Mengambil API key dari Environment Variable Vercel (fallback ke key sementara)
  const API_KEY = process.env.VT_API_KEY || '8ef47bcd93cc6a460b336a9c6bc087610f5b802fa1dc57a54976be8c1b2c633f';

  const form = new formidable.IncomingForm({
    maxFileSize: 4.5 * 1024 * 1024, // Batas maksimal upload Vercel Serverless (4.5MB)
  });

  form.parse(req, async (err, fields, files) => {
    if (err) {
      return res.status(400).json({ error: 'File terlalu besar (Maks 4.5 MB di Vercel) atau gagal diunggah.' });
    }

    const uploadedFile = Array.isArray(files.file) ? files.file[0] : files.file;
    if (!uploadedFile) {
      return res.status(400).json({ error: 'Tidak ada file yang dipilih.' });
    }

    const filePath = uploadedFile.filepath;

    try {
      // 1. Baca file dan siapkan FormData untuk dikirim ke VirusTotal
      const fileBuffer = fs.readFileSync(filePath);
      const blob = new Blob([fileBuffer], { type: uploadedFile.mimetype || 'application/octet-stream' });

      const vtFormData = new FormData();
      vtFormData.append('file', blob, uploadedFile.originalFilename || 'unknown_file');

      // 2. Upload file ke VirusTotal
      const uploadResponse = await fetch('https://www.virustotal.com/api/v3/files', {
        method: 'POST',
        headers: {
          'x-apikey': API_KEY,
        },
        body: vtFormData,
      });

      const uploadData = await uploadResponse.json();

      if (!uploadResponse.ok) {
        throw new Error(uploadData.error?.message || 'Gagal mengunggah ke VirusTotal');
      }

      const analysisId = uploadData.data.id;

      // 3. Polling status analisis (maksimal 6x cek agar tidak timeout di Vercel)
      let analysisResult = null;
      for (let i = 0; i < 6; i++) {
        await sleep(3500); // Tunggu 3.5 detik tiap pengecekan

        const checkResponse = await fetch(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, {
          headers: {
            'x-apikey': API_KEY,
          },
        });

        const checkData = await checkResponse.json();
        const status = checkData.data?.attributes?.status;

        if (status === 'completed') {
          analysisResult = checkData.data;
          break;
        }
      }

      // Hapus file sementara dari server
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);

      if (!analysisResult) {
        return res.status(202).json({
          status: 'queued',
          message: 'File sedang diantrekan oleh VirusTotal. Coba scan ulang file yang sama dalam 15-30 detik untuk melihat hasil instan dari cache.',
        });
      }

      return res.status(200).json({
        status: 'completed',
        fileName: uploadedFile.originalFilename,
        stats: analysisResult.attributes.stats,
        results: analysisResult.attributes.results,
      });

    } catch (error) {
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
      return res.status(500).json({ error: error.message || 'Terjadi kesalahan pada server.' });
    }
  });
}

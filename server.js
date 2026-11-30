require('dotenv').config();
const express = require('express');
const multer = require('multer');
const axios = require('axios');
const FormData = require('form-data');
const fs = require('fs');
const path = require('path');

const app = express();
const upload = multer({ dest: 'uploads/' }); // Folder sementara untuk upload
const VT_API_KEY = process.env.VT_API_KEY;

app.use(express.static('public'));

// Endpoint untuk upload dan scan file
app.post('/api/scan', upload.single('file'), async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'Tidak ada file yang diunggah.' });
    }

    const filePath = req.file.path;

    try {
        // 1. Siapkan file untuk dikirim ke VirusTotal
        const form = new FormData();
        form.append('file', fs.createReadStream(filePath), req.file.originalname);

        // 2. Upload file ke VirusTotal API v3
        const uploadResponse = await axios.post('https://www.virustotal.com/api/v3/files', form, {
            headers: {
                ...form.getHeaders(),
                'x-apikey': VT_API_KEY
            },
            maxContentLength: Infinity,
            maxBodyLength: Infinity
        });

        const analysisId = uploadResponse.data.data.id;

        // 3. Tunggu hasil analisis (Polling setiap 3 detik)
        let status = 'queued';
        let analysisResult = null;

        while (status !== 'completed') {
            await new Promise(resolve => setTimeout(resolve, 3000)); // Jeda 3 detik
            
            const reportResponse = await axios.get(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, {
                headers: { 'x-apikey': VT_API_KEY }
            });

            status = reportResponse.data.data.attributes.status;
            if (status === 'completed') {
                analysisResult = reportResponse.data.data.attributes;
            }
        }

        // 4. Hapus file sementara dari server kita
        fs.unlinkSync(filePath);

        // 5. Kirim hasil ke frontend
        res.json({
            fileName: req.file.originalname,
            stats: analysisResult.stats,
            results: analysisResult.results
        });

    } catch (error) {
        // Pastikan file sementara dihapus jika terjadi error
        if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
        
        console.error(error.response ? error.response.data : error.message);
        res.status(500).json({ 
            error: 'Gagal memindai file. Pastikan ukuran file di bawah 32MB dan API Key valid.' 
        });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Server berjalan di http://localhost:${PORT}`);
});

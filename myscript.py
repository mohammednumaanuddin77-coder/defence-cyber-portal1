import React, { useState, useEffect, useRef } from 'react';
import { initializeApp } from 'firebase/app';
import { getAuth, signInWithCustomToken, signInAnonymously } from 'firebase/auth';
import { getFirestore, collection, doc, setDoc, onSnapshot, query, where, serverTimestamp } from 'firebase/firestore';
import { Send, FileText, Link, Image, Mic, Play, X, Eye, Shield, AlertTriangle, CheckCircle, Slash, Download, StopCircle, Bot } from 'lucide-react';

// Converts PCM audio to a WAV file Blob
const pcmToWav = (pcmData, sampleRate) => {
    const pcm16 = new Int16Array(pcmData.buffer);
    const numSamples = pcm16.length;
    const buffer = new ArrayBuffer(44 + numSamples * 2);
    const dataView = new DataView(buffer);

    // Write WAV header
    // RIFF identifier
    writeString(dataView, 0, 'RIFF');
    // File size
    dataView.setUint32(4, 36 + numSamples * 2, true);
    // RIFF format
    writeString(dataView, 8, 'WAVE');
    // fmt chunk identifier
    writeString(dataView, 12, 'fmt ');
    // fmt chunk size
    dataView.setUint32(16, 16, true);
    // Audio format (1 = PCM)
    dataView.setUint16(20, 1, true);
    // Number of channels
    dataView.setUint16(22, 1, true);
    // Sample rate
    dataView.setUint32(24, sampleRate, true);
    // Byte rate
    dataView.setUint32(28, sampleRate * 2, true);
    // Block align
    dataView.setUint16(32, 2, true);
    // Bits per sample
    dataView.setUint16(34, 16, true);
    // data chunk identifier
    writeString(dataView, 36, 'data');
    // data chunk size
    dataView.setUint32(40, numSamples * 2, true);

    // Write PCM data
    for (let i = 0; i < numSamples; i++) {
        dataView.setInt16(44 + i * 2, pcm16[i], true);
    }

    return new Blob([dataView], { type: 'audio/wav' });
};

// Helper function for writing strings to a DataView
const writeString = (view, offset, string) => {
    for (let i = 0; i < string.length; i++) {
        view.setUint8(offset + i, string.charCodeAt(i));
    }
};

// IMPORTANT: This API call simulates the AI/ML analysis.
// In a production environment, this would be a secure, on-premise model.
const geminiApiCall = async (prompt, image, incidentType) => {
    let userPrompt;
    if (incidentType === 'text' || incidentType === 'url') {
        userPrompt = `Analyze the following user input for cyber threats. Classify it as one of the following: 'Fraud', 'Malware', 'Phishing', 'Espionage Indicators', or 'Low Risk'. Assign a risk level: 'High', 'Medium', or 'Low'. Provide a detailed summary and a list of actionable mitigation steps. The user's input is: "${prompt}".`;
    } else if (incidentType === 'image') {
        userPrompt = `Analyze the following image and its context for cyber threats. Look for malicious content, espionage patterns, or targeted threat campaigns. Classify the threat as one of the following: 'Fraud', 'Malware', 'Phishing', 'Espionage Indicators', or 'Low Risk'. Assign a risk level: 'High', 'Medium', or 'Low'. Provide a detailed summary and a list of actionable mitigation steps. The user's description is: "${prompt}".`;
    }

    const payload = {
        contents: [{
            role: "user",
            parts: [{ text: userPrompt }]
        }],
        generationConfig: {
            responseMimeType: "application/json",
            responseSchema: {
                type: "OBJECT",
                properties: {
                    "classification": { "type": "STRING" },
                    "risk_level": { "type": "STRING" },
                    "malicious_content_detected": { "type": "BOOLEAN" },
                    "analysis_summary": { "type": "STRING" },
                    "mitigation_steps": { "type": "ARRAY", "items": { "type": "STRING" } }
                }
            }
        },
        tools: [{ "google_search": {} }],
        systemInstruction: {
            parts: [{ text: "You are an AI-enabled cyber threat analysis engine for a secure defense portal. Your primary function is to classify and analyze user-submitted content to detect cyber threats. Always provide a clear classification and risk level, with a summary and specific, actionable mitigation steps. Do not use conversational language. Your output must be a valid JSON object." }]
        },
    };
    if (image) {
        payload.contents[0].parts.push({ inlineData: { mimeType: 'image/jpeg', data: image } });
    }
    
    const apiKey = "";
    const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-05-20:generateContent?key=${apiKey}`;

    try {
        const response = await fetch(apiUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        
        if (!response.ok) {
            throw new Error(`API call failed with status: ${response.status}`);
        }
        
        const result = await response.json();
        const jsonString = result.candidates?.[0]?.content?.parts?.[0]?.text;
        
        if (!jsonString) {
             console.error("No JSON response from API:", JSON.stringify(result));
             throw new Error("API did not return a valid JSON string.");
        }
        
        try {
            return JSON.parse(jsonString);
        } catch (parseError) {
            console.error("Failed to parse JSON:", parseError);
            throw new Error("Failed to parse JSON response from API.");
        }
    } catch (error) {
        console.error("Failed to fetch from API:", error);
        return {
            classification: "Unknown",
            risk_level: "Medium",
            malicious_content_detected: false,
            analysis_summary: "An error occurred during AI analysis. This could be due to a malformed response from the analysis engine. Please escalate this incident for manual review.",
            mitigation_steps: ["Escalate to CERT-Army for manual investigation."]
        };
    }
};

const getStatusIcon = (risk) => {
  switch (risk) {
    case 'High':
      return <AlertTriangle className="text-red-500 w-6 h-6 mr-2 animate-pulse" />;
    case 'Medium':
      return <AlertTriangle className="text-yellow-500 w-6 h-6 mr-2" />;
    case 'Low':
      return <CheckCircle className="text-green-500 w-6 h-6 mr-2" />;
    default:
      return <Slash className="text-gray-500 w-6 h-6 mr-2" />;
  }
};

const getClassificationIcon = (classification) => {
  switch (classification) {
    case 'Phishing':
      return <Link className="text-orange-400 w-5 h-5" />;
    case 'Malware':
      return <Download className="text-red-400 w-5 h-5" />;
    case 'Espionage Indicators':
      return <Eye className="text-purple-400 w-5 h-5" />;
    case 'Fraud':
      return <Shield className="text-yellow-400 w-5 h-5" />;
    case 'Low Risk':
      return <CheckCircle className="text-green-400 w-5 h-5" />;
    default:
      return <FileText className="text-gray-400 w-5 h-5" />;
  }
};

const App = () => {
  const [role, setRole] = useState(null);
  const [incidentType, setIncidentType] = useState('text');
  const [reportInput, setReportInput] = useState('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [certifiedIncidents, setCertifiedIncidents] = useState([]);
  const fileInputRef = useRef(null);
  const userIdRef = useRef(null);
  const [db, setDb] = useState(null);
  const [appId, setAppId] = useState(null);
  const [isRecording, setIsRecording] = useState(false);
  const mediaRecorderRef = useRef(null);
  const audioChunksRef = useRef([]);
  const [isPlayingBriefing, setIsPlayingBriefing] = useState(false);
  const [generatedResponse, setGeneratedResponse] = useState(null);
  const [isGeneratingResponse, setIsGeneratingResponse] = useState(false);
  const [expandedGuide, setExpandedGuide] = useState(null);
  const [isExpandingGuide, setIsExpandingGuide] = useState(false);
  const [completePlan, setCompletePlan] = useState(null);
  const [isGeneratingPlan, setIsGeneratingPlan] = useState(false);
  const [trendAnalysis, setTrendAnalysis] = useState(null);
  const [isAnalyzingTrends, setIsAnalyzingTrends] = useState(false);

  useEffect(() => {
    try {
      const firebaseConfig = JSON.parse(typeof __firebase_config !== 'undefined' ? __firebase_config : '{}');
      const app = initializeApp(firebaseConfig);
      const auth = getAuth(app);
      const firestoreDb = getFirestore(app);
      setDb(firestoreDb);
      const currentAppId = typeof __app_id !== 'undefined' ? __app_id : 'default-app-id';
      setAppId(currentAppId);

      const initAuth = async () => {
        try {
          if (typeof __initial_auth_token !== 'undefined') {
            await signInWithCustomToken(auth, __initial_auth_token);
          } else {
            await signInAnonymously(auth);
          }
          userIdRef.current = auth.currentUser?.uid || crypto.randomUUID();
        } catch (e) {
          console.error("Firebase auth error:", e);
        }
      };
      initAuth();
    } catch (e) {
      console.error("Firebase initialization error:", e);
    }
  }, []);

  useEffect(() => {
    if (db && role === 'cert_army') {
      const q = query(collection(db, 'artifacts', appId, 'public', 'data', 'incidents'));
      const unsubscribe = onSnapshot(q, (snapshot) => {
        const incidents = [];
        snapshot.forEach(doc => {
          incidents.push({ id: doc.id, ...doc.data() });
        });
        // Sort incidents by risk level: High, Medium, Low
        incidents.sort((a, b) => {
          const riskOrder = { 'High': 1, 'Medium': 2, 'Low': 3, 'Unknown': 4 };
          return riskOrder[a.analysis.risk_level] - riskOrder[b.analysis.risk_level];
        });
        setCertifiedIncidents(incidents);
      }, (error) => {
        console.error("Error fetching incidents:", error);
      });
      return () => unsubscribe();
    }
  }, [db, role, appId]);

  // Voice-to-Text Feature Logic
  const handleVoiceReport = async () => {
    if (isRecording) {
      mediaRecorderRef.current.stop();
      setIsRecording(false);
    } else {
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        mediaRecorderRef.current = new MediaRecorder(stream, { mimeType: 'audio/webm' });
        audioChunksRef.current = [];
        mediaRecorderRef.current.ondataavailable = (event) => {
          audioChunksRef.current.push(event.data);
        };
        mediaRecorderRef.current.onstop = async () => {
          const audioBlob = new Blob(audioChunksRef.current, { type: 'audio/webm' });
          const reader = new FileReader();
          reader.onloadend = async () => {
            const base64Audio = reader.result.split(',')[1];
            await transcribeAudio(base64Audio);
            stream.getTracks().forEach(track => track.stop());
          };
          reader.readAsDataURL(audioBlob);
        };
        mediaRecorderRef.current.start();
        setIsRecording(true);
      } catch (err) {
        console.error('Error accessing microphone:', err);
      }
    }
  };

  const transcribeAudio = async (base64Audio) => {
    try {
      const payload = {
        contents: [{
          role: "user",
          parts: [
            { text: "Transcribe the following audio recording." },
            { inlineData: { mimeType: 'audio/webm', data: base64Audio } }
          ]
        }]
      };
      const apiKey = "";
      const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-05-20:generateContent?key=${apiKey}`;

      const response = await fetch(apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const result = await response.json();
      const transcribedText = result?.candidates?.[0]?.content?.parts?.[0]?.text;
      if (transcribedText) {
        setReportInput(transcribedText);
        setIncidentType('text');
      }
    } catch (err) {
      console.error('Transcription API error:', err);
    }
  };

  // Text-to-Speech Feature Logic
  const handleAudioBriefing = async () => {
    if (isPlayingBriefing) {
      return;
    }
    setIsPlayingBriefing(true);

    let briefingText = "Good morning, CERT-Army staff. Here is your daily cyber threat briefing. ";
    const topIncidents = certifiedIncidents.slice(0, 3);
    if (topIncidents.length === 0) {
      briefingText += "There are no new high-risk incidents to report at this time. All clear.";
    } else {
      topIncidents.forEach((incident, index) => {
        briefingText += `Incident number ${index + 1}: Classified as ${incident.analysis.classification} with a risk level of ${incident.analysis.risk_level}. Summary: ${incident.analysis.analysis_summary}. `;
      });
      briefingText += "That concludes the briefing. Stay vigilant.";
    }
    
    try {
      const payload = {
        contents: [{
            parts: [{ text: briefingText }]
        }],
        generationConfig: {
            responseModalities: ["AUDIO"],
            speechConfig: {
                voiceConfig: {
                    prebuiltVoiceConfig: { voiceName: "Rasalgethi" }
                }
            }
        },
        model: "gemini-2.5-flash-preview-tts"
      };
      const apiKey = "";
      const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-tts:generateContent?key=${apiKey}`;

      const response = await fetch(apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const result = await response.json();
      const part = result?.candidates?.[0]?.content?.parts?.[0];
      const audioData = part?.inlineData?.data;
      const mimeType = part?.inlineData?.mimeType;
      const sampleRate = parseInt(mimeType.match(/rate=(\d+)/)[1], 10);
      const pcmData = Uint8Array.from(atob(audioData), c => c.charCodeAt(0));
      
      const wavBlob = pcmToWav(pcmData, sampleRate);
      const audioUrl = URL.createObjectURL(wavBlob);
      const audio = new Audio(audioUrl);
      audio.play();
      audio.onended = () => {
        setIsPlayingBriefing(false);
        URL.revokeObjectURL(audioUrl);
      };

    } catch (err) {
      console.error("Error generating or playing audio briefing:", err);
      setIsPlayingBriefing(false);
    }
  };

  // --- AI-powered Features from previous update ---
  
  // AI-Powered Response Generation (for CERT-Army)
  const handleGenerateResponse = async (incident) => {
    setIsGeneratingResponse(true);
    const prompt = `Draft a professional, yet concise, email response from a CERT-Army staff member to a Defence member who reported a cyber incident. Thank them for their report, confirm that the incident has been received and is being reviewed, and briefly mention the AI-generated risk classification and summary. The incident details are as follows:\n\nUser ID: ${incident.userId}\nReport Content: ${incident.reportContent}\nAI Analysis: ${incident.analysis.risk_level} risk, classified as ${incident.analysis.classification}. Summary: ${incident.analysis.analysis_summary}.`;
    
    try {
      const payload = {
        contents: [{ role: "user", parts: [{ text: prompt }] }],
        systemInstruction: {
          parts: [{ text: "You are an official CERT-Army email response assistant. Your goal is to draft a professional and courteous email to a Defence member. Do not add subject lines or a greeting. Start with the body of the email. Keep it concise." }]
        }
      };
      const apiKey = "";
      const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-05-20:generateContent?key=${apiKey}`;
      const response = await fetch(apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const result = await response.json();
      const draftedText = result?.candidates?.[0]?.content?.parts?.[0]?.text;
      setGeneratedResponse(draftedText);
    } catch (err) {
      console.error("Failed to generate response:", err);
      setGeneratedResponse("An error occurred while generating the response. Please draft it manually.");
    } finally {
      setIsGeneratingResponse(false);
    }
  };

  // AI-Powered Mitigation Guide Expansion (for Users)
  const handleExpandGuide = async (mitigationStep) => {
    setIsExpandingGuide(true);
    setExpandedGuide(null);
    const prompt = `Provide a detailed, step-by-step guide for the following cybersecurity mitigation action: "${mitigationStep}". Format the guide using clear steps and make it easy for a non-technical user to follow.`;
    
    try {
      const payload = {
        contents: [{ role: "user", parts: [{ text: prompt }] }],
        systemInstruction: {
          parts: [{ text: "You are a cybersecurity guide assistant. Your goal is to provide clear, actionable instructions. Do not use conversational language. Simply provide the guide." }]
        }
      };
      const apiKey = "";
      const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-05-20:generateContent?key=${apiKey}`;
      const response = await fetch(apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const result = await response.json();
      const guideText = result?.candidates?.[0]?.content?.parts?.[0]?.text;
      setExpandedGuide(guideText);
    } catch (err) {
      console.error("Failed to expand guide:", err);
      setExpandedGuide("An error occurred while generating the detailed guide.");
    } finally {
      setIsExpandingGuide(false);
    }
  };

  // --- NEW: AI-Powered Complete Mitigation Plan ---
  const handleGeneratePlan = async () => {
    setIsGeneratingPlan(true);
    setCompletePlan(null);
    const prompt = `Based on the following incident analysis, create a comprehensive, multi-step risk mitigation plan. The plan should be structured logically with a clear introduction, numbered steps, and a concluding statement. The analysis is:\n\nRisk Level: ${analysisResult.risk_level}\nClassification: ${analysisResult.classification}\nSummary: ${analysisResult.analysis_summary}\nSuggested Actions: ${analysisResult.mitigation_steps.join(', ')}`;
    
    try {
      const payload = {
        contents: [{ role: "user", parts: [{ text: prompt }] }],
        systemInstruction: {
          parts: [{ text: "You are a cybersecurity incident planner. Your goal is to create a full, detailed mitigation plan based on a given analysis. Structure the response using Markdown. Use clear headings for each section. Do not include any conversational intro or outro." }]
        }
      };
      const apiKey = "";
      const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-05-20:generateContent?key=${apiKey}`;
      const response = await fetch(apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const result = await response.json();
      const planText = result?.candidates?.[0]?.content?.parts?.[0]?.text;
      setCompletePlan(planText);
    } catch (err) {
      console.error("Failed to generate plan:", err);
      setCompletePlan("An error occurred while generating the complete plan. Please try again.");
    } finally {
      setIsGeneratingPlan(false);
    }
  };

  // --- NEW: AI-Powered Trend Analysis ---
  const handleAnalyzeTrends = async () => {
    setIsAnalyzingTrends(true);
    setTrendAnalysis(null);
    const highRiskIncidents = certifiedIncidents.filter(i => i.analysis.risk_level === 'High' || i.analysis.risk_level === 'Medium');
    if (highRiskIncidents.length === 0) {
      setTrendAnalysis("No high or medium-risk incidents to analyze for trends.");
      setIsAnalyzingTrends(false);
      return;
    }
    
    const incidentSummaries = highRiskIncidents.map(i => `Classification: ${i.analysis.classification}, Risk: ${i.analysis.risk_level}, Summary: ${i.analysis.analysis_summary}`).join('\n- ');
    const prompt = `Analyze the following list of recent cyber incident summaries. Identify and report on any notable trends, commonalities, or emerging threats. Provide the analysis in a clear, concise report format with headings. The incident summaries are:\n- ${incidentSummaries}`;
    
    try {
      const payload = {
        contents: [{ role: "user", parts: [{ text: prompt }] }],
        systemInstruction: {
          parts: [{ text: "You are a senior cyber threat analyst. Your goal is to provide a brief report on threat trends based on provided data. Do not include any conversational intro or outro." }]
        }
      };
      const apiKey = "";
      const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-05-20:generateContent?key=${apiKey}`;
      const response = await fetch(apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const result = await response.json();
      const trendReport = result?.candidates?.[0]?.content?.parts?.[0]?.text;
      setTrendAnalysis(trendReport);
    } catch (err) {
      console.error("Failed to analyze trends:", err);
      setTrendAnalysis("An error occurred while analyzing trends. Please try again.");
    } finally {
      setIsAnalyzingTrends(false);
    }
  };

  const handleReport = async (e) => {
    e.preventDefault();
    if (!reportInput.trim() || isAnalyzing) return;

    setIsAnalyzing(true);
    setAnalysisResult(null);
    setExpandedGuide(null);
    setCompletePlan(null);

    let imageBase64 = null;
    if (incidentType === 'image' && fileInputRef.current?.files[0]) {
      const file = fileInputRef.current.files[0];
      const reader = new FileReader();
      reader.onloadend = async () => {
        imageBase64 = reader.result.split(',')[1];
        await processReport(reportInput, imageBase64);
      };
      reader.readAsDataURL(file);
    } else {
      await processReport(reportInput, null);
    }
  };

  const processReport = async (input, image) => {
    try {
      const analysis = await geminiApiCall(input, image, incidentType);
      setAnalysisResult(analysis);
      
      const newIncident = {
        userId: userIdRef.current,
        reportType: incidentType,
        reportContent: input,
        analysis,
        timestamp: serverTimestamp()
      };
      
      const incidentsCollectionRef = collection(db, 'artifacts', appId, 'public', 'data', 'incidents');
      await setDoc(doc(incidentsCollectionRef, `incident-${Date.now()}`), newIncident);
      
    } catch (error) {
      console.error("Failed to process report:", error);
      setAnalysisResult({
        classification: "Unknown",
        risk_level: "Medium",
        malicious_content_detected: false,
        analysis_summary: "An error occurred during AI analysis. Manual review is required.",
        mitigation_steps: ["Escalate to CERT-Army for manual investigation."]
      });
    } finally {
      setIsAnalyzing(false);
    }
  };

  const renderRoleSelection = () => (
    <div className="flex flex-col items-center justify-center h-full text-center">
      <h1 className="text-4xl font-bold mb-6">Welcome to the Defence Cyber Portal</h1>
      <p className="text-lg text-gray-400 mb-8">Please select your role to proceed.</p>
      <div className="flex space-x-6">
        <button
          onClick={() => setRole('user')}
          className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-4 px-8 rounded-full shadow-lg transition-transform transform hover:scale-105"
        >
          I am Defence Personnel
        </button>
        <button
          onClick={() => setRole('cert_army')}
          className="bg-green-600 hover:bg-green-700 text-white font-bold py-4 px-8 rounded-full shadow-lg transition-transform transform hover:scale-105"
        >
          I am CERT-Army Staff
        </button>
      </div>
    </div>
  );

  const renderUserPortal = () => (
    <div className="flex flex-col h-full overflow-hidden">
      <header className="bg-gray-800 p-6 flex items-center justify-between shadow-lg">
        <h2 className="text-3xl font-bold flex items-center">
          <Shield className="w-8 h-8 mr-3 text-indigo-400" />
          Secure Incident Reporting
        </h2>
        <button
          onClick={() => setRole(null)}
          className="bg-red-600 hover:bg-red-700 text-white py-2 px-6 rounded-full font-semibold transition-colors"
        >
          Log Out
        </button>
      </header>
      
      <main className="flex-grow p-8 overflow-y-auto">
        <div className="bg-gray-800 p-8 rounded-3xl shadow-lg border border-gray-700">
          <h3 className="text-2xl font-semibold mb-6 text-center">Report a New Incident</h3>
          <div className="flex justify-center space-x-4 mb-6">
            <button
              onClick={() => setIncidentType('text')}
              className={`py-2 px-4 rounded-full font-semibold ${incidentType === 'text' ? 'bg-indigo-600 text-white' : 'bg-gray-700 text-gray-300'}`}
            >
              <FileText className="inline w-4 h-4 mr-2" /> Text/Message
            </button>
            <button
              onClick={() => setIncidentType('url')}
              className={`py-2 px-4 rounded-full font-semibold ${incidentType === 'url' ? 'bg-indigo-600 text-white' : 'bg-gray-700 text-gray-300'}`}
            >
              <Link className="inline w-4 h-4 mr-2" /> URL
            </button>
            <button
              onClick={() => setIncidentType('image')}
              className={`py-2 px-4 rounded-full font-semibold ${incidentType === 'image' ? 'bg-indigo-600 text-white' : 'bg-gray-700 text-gray-300'}`}
            >
              <Image className="inline w-4 h-4 mr-2" /> Image
            </button>
          </div>

          <form onSubmit={handleReport} className="space-y-6">
            {incidentType === 'text' && (
              <>
                <textarea
                  value={reportInput}
                  onChange={(e) => setReportInput(e.target.value)}
                  rows="4"
                  placeholder="Paste the suspicious text message here or record a voice message..."
                  className="w-full p-4 rounded-xl bg-gray-900 border border-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
                <button
                  type="button"
                  onClick={handleVoiceReport}
                  className={`w-full py-3 px-6 rounded-full font-bold shadow-lg flex items-center justify-center space-x-2 transition-transform transform hover:scale-105 ${isRecording ? 'bg-red-600 hover:bg-red-700' : 'bg-gray-700 hover:bg-gray-600'}`}
                >
                  {isRecording ? <StopCircle className="w-5 h-5 animate-pulse" /> : <Mic className="w-5 h-5" />}
                  <span>{isRecording ? 'Stop Recording' : 'Record Incident ✨'}</span>
                </button>
              </>
            )}
            {incidentType === 'url' && (
              <input
                type="text"
                value={reportInput}
                onChange={(e) => setReportInput(e.target.value)}
                placeholder="Enter the suspicious URL here..."
                className="w-full p-4 rounded-xl bg-gray-900 border border-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
            )}
            {incidentType === 'image' && (
              <>
                <p className="text-sm text-gray-400">Attach the image file and provide a brief description below.</p>
                <input
                  type="file"
                  accept="image/jpeg,image/png"
                  ref={fileInputRef}
                  className="w-full p-4 rounded-xl bg-gray-900 border border-gray-700 text-gray-400 file:mr-4 file:py-2 file:px-4 file:rounded-full file:border-0 file:text-sm file:font-semibold file:bg-indigo-50 file:text-indigo-700 hover:file:bg-indigo-100"
                />
                <textarea
                  value={reportInput}
                  onChange={(e) => setReportInput(e.target.value)}
                  rows="2"
                  placeholder="Describe the context of the image..."
                  className="w-full p-4 rounded-xl bg-gray-900 border border-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </>
            )}
            <button
              type="submit"
              disabled={isAnalyzing || !reportInput.trim()}
              className={`w-full py-4 px-6 rounded-full font-bold shadow-lg transition-transform transform hover:scale-105 ${isAnalyzing ? 'bg-indigo-800 cursor-not-allowed' : 'bg-indigo-600 hover:bg-indigo-700'}`}
            >
              {isAnalyzing ? 'Analyzing...' : 'Submit for Analysis'}
            </button>
          </form>
        </div>
        
        {analysisResult && (
          <div className={`mt-8 p-8 rounded-3xl shadow-lg border border-gray-700 transition-all duration-300 ${analysisResult.risk_level === 'High' ? 'bg-red-900 border-red-700' : analysisResult.risk_level === 'Medium' ? 'bg-yellow-900 border-yellow-700' : 'bg-green-900 border-green-700'}`}>
            <div className="flex items-center mb-4">
              {getStatusIcon(analysisResult.risk_level)}
              <h4 className="text-xl font-bold">Analysis Result: <span className="uppercase">{analysisResult.risk_level} Risk</span></h4>
            </div>
            <p className="text-lg font-semibold mb-2">Classification: {analysisResult.classification}</p>
            <p className="text-gray-200 mb-4">{analysisResult.analysis_summary}</p>
            
            <h5 className="text-lg font-semibold mb-2">Recommended Mitigation Steps (Playbook)</h5>
            <div className="space-y-4">
              <ul className="list-disc list-inside space-y-2 text-gray-300">
                {analysisResult.mitigation_steps.map((step, index) => (
                  <li key={index} className="flex items-center justify-between">
                    <span>{step}</span>
                    <button
                      onClick={() => handleExpandGuide(step)}
                      disabled={isExpandingGuide}
                      className="ml-4 py-1 px-4 text-xs rounded-full bg-indigo-500 text-white font-semibold hover:bg-indigo-600 transition-colors duration-200"
                    >
                      {isExpandingGuide ? 'Expanding...' : 'Expand Guide ✨'}
                    </button>
                  </li>
                ))}
              </ul>
              <button
                  onClick={handleGeneratePlan}
                  disabled={isGeneratingPlan}
                  className={`w-full py-2 px-4 rounded-full font-semibold shadow-lg transition-transform transform hover:scale-105 ${isGeneratingPlan ? 'bg-purple-800 cursor-not-allowed' : 'bg-purple-600 hover:bg-purple-700'}`}
              >
                  {isGeneratingPlan ? 'Generating Plan...' : 'Generate Complete Plan ✨'}
              </button>
            </div>

            {expandedGuide && (
              <div className="mt-4 p-4 rounded-xl bg-gray-900 border border-gray-700 whitespace-pre-wrap">
                <h6 className="font-bold text-indigo-400 mb-2">Detailed Guide</h6>
                {expandedGuide}
              </div>
            )}
            
            {completePlan && (
              <div className="mt-4 p-4 rounded-xl bg-gray-900 border border-gray-700 whitespace-pre-wrap">
                <h6 className="font-bold text-purple-400 mb-2">Comprehensive Mitigation Plan</h6>
                {completePlan}
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );

  const renderCertArmyPortal = () => (
    <div className="flex flex-col h-full overflow-hidden">
      <header className="bg-gray-800 p-6 flex items-center justify-between shadow-lg">
        <h2 className="text-3xl font-bold flex items-center">
          <Shield className="w-8 h-8 mr-3 text-green-400" />
          CERT-Army Dashboard
        </h2>
        <div className="flex items-center space-x-4">
          <span className="text-sm text-gray-400">User ID: <span className="font-mono text-xs">{userIdRef.current}</span></span>
          <button
            onClick={() => setRole(null)}
            className="bg-red-600 hover:bg-red-700 text-white py-2 px-6 rounded-full font-semibold transition-colors"
          >
            Log Out
          </button>
        </div>
      </header>
      
      <main className="flex-grow p-8 overflow-y-auto">
        <div className="flex justify-between items-center mb-6">
          <h3 className="text-2xl font-bold">Risk-Ranked Incidents</h3>
          <div className="flex space-x-4">
            <button
              onClick={handleAudioBriefing}
              disabled={isPlayingBriefing}
              className={`py-2 px-6 rounded-full font-semibold shadow-lg flex items-center space-x-2 transition-transform transform hover:scale-105 ${isPlayingBriefing ? 'bg-green-800 cursor-not-allowed' : 'bg-green-600 hover:bg-green-700'}`}
            >
              <Play className="w-5 h-5" />
              <span>{isPlayingBriefing ? 'Playing Briefing...' : 'Audio Briefing ✨'}</span>
            </button>
            <button
                onClick={handleAnalyzeTrends}
                disabled={isAnalyzingTrends}
                className={`py-2 px-6 rounded-full font-semibold shadow-lg flex items-center space-x-2 transition-transform transform hover:scale-105 ${isAnalyzingTrends ? 'bg-orange-800 cursor-not-allowed' : 'bg-orange-600 hover:bg-orange-700'}`}
            >
                <Bot className="w-5 h-5" />
                <span>{isAnalyzingTrends ? 'Analyzing...' : 'Analyze Trends ✨'}</span>
            </button>
          </div>
        </div>

        {trendAnalysis && (
            <div className="mb-6 p-6 rounded-xl bg-gray-800 border border-gray-700 whitespace-pre-wrap">
                <h4 className="font-bold text-lg text-orange-400 mb-2">AI-Generated Trend Analysis</h4>
                {trendAnalysis}
            </div>
        )}

        <div className="space-y-6">
          {certifiedIncidents.length === 0 ? (
            <div className="text-center text-gray-500 py-10">No incidents to display.</div>
          ) : (
            certifiedIncidents.map(incident => (
              <div key={incident.id} className="bg-gray-800 p-6 rounded-3xl shadow-xl transition-transform transform hover:scale-[1.01]">
                <div className="flex justify-between items-center mb-4">
                  <div className="flex items-center">
                    {getStatusIcon(incident.analysis.risk_level)}
                    <div className="text-lg font-bold uppercase">{incident.analysis.risk_level} Risk</div>
                  </div>
                  <div className="text-gray-400 text-sm">{new Date(incident.timestamp?.toDate()).toLocaleString()}</div>
                </div>
                <div className="flex items-center space-x-2 mb-2">
                  {getClassificationIcon(incident.analysis.classification)}
                  <span className="font-semibold">{incident.analysis.classification}</span>
                </div>
                <p className="text-sm text-gray-400 mb-2">User ID: {incident.userId}</p>
                <p className="text-gray-300 mb-4">{incident.analysis.analysis_summary}</p>
                <div className="space-y-2">
                  <span className="font-semibold text-gray-300">User's Report:</span>
                  <p className="bg-gray-900 p-4 rounded-xl font-mono text-sm text-gray-400 whitespace-pre-wrap">{incident.reportContent}</p>
                </div>
                <div className="mt-4 flex items-center space-x-4">
                  <button
                    onClick={() => handleGenerateResponse(incident)}
                    disabled={isGeneratingResponse}
                    className={`py-2 px-6 rounded-full font-semibold shadow-lg flex items-center space-x-2 transition-transform transform hover:scale-105 ${isGeneratingResponse ? 'bg-indigo-800 cursor-not-allowed' : 'bg-indigo-600 hover:bg-indigo-700'}`}
                  >
                    <Send className="w-5 h-5" />
                    <span>{isGeneratingResponse ? 'Drafting...' : 'Generate Response ✨'}</span>
                  </button>
                  {generatedResponse && (
                    <div className="flex-1 p-4 rounded-xl bg-gray-900 border border-gray-700 whitespace-pre-wrap text-sm text-gray-300">
                      <h6 className="font-bold text-indigo-400 mb-2">Drafted Response</h6>
                      {generatedResponse}
                    </div>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </main>
    </div>
  );

  return (
    <div className="h-screen bg-gray-950 text-gray-100 font-sans antialiased overflow-hidden">
      <style>{`
        body { background-color: #030712; }
      `}</style>
      {role === 'user' && renderUserPortal()}
      {role === 'cert_army' && renderCertArmyPortal()}
      {!role && renderRoleSelection()}
    </div>
  );
};

export default App;

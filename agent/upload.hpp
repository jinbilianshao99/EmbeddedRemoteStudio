#pragma once

#include "download.hpp"

using FrameReader = std::function<studio::Frame(std::chrono::steady_clock::time_point,const std::function<void()>&)>;
void uploadFile(const std::string& path, std::uint64_t size, studio::Header request,
                const FrameReader& receive, const FrameWriter& send,
                int checkpointDirectory,const std::string& token,unsigned window,
                std::uint64_t stagingLimit,std::size_t windowBytes,xfer::Plan* plan=nullptr);

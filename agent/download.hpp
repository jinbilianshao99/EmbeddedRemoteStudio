#pragma once

#include "protocol.hpp"
#include "xfer_contract.hpp"
#include "mux.hpp"
#include "coredump.hpp"
#include <functional>
#include <string>

using FrameWriter = std::function<void(studio::Header, const void*, std::size_t)>;
void downloadFile(const std::string& path, studio::Header header, const FrameWriter& send,
                  std::uint64_t offset = 0, const std::string& prefix = {},
                  const CoreSettings* core = nullptr,std::size_t windowBytes=0,
                  const std::function<studio::StreamAck()>& feedback={},const xfer::Plan* plan=nullptr);

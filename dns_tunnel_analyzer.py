#!/usr/bin/env python3
"""
DNS隧道分析工具 - 用于检测和分析潜在的DNS隧道通信
"""

import argparse
import json
import math
import re
from collections import defaultdict, Counter
from datetime import datetime
from typing import List, Dict, Tuple, Optional, Set
import base64
import binascii

try:
    from scapy.all import rdpcap, DNS, DNSQR, IP
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


class DNSTunnelAnalyzer:
    """DNS隧道分析器"""
    
    def __init__(self, entropy_threshold: float = 3.8, frequency_threshold: float = 15.0,
                 min_query_threshold: int = 2, printable_char_ratio: float = 0.7,
                 required_anomaly_indicators: int = 2):
        """
        初始化分析器
        
        参数:
            entropy_threshold: 熵值阈值，高于此值视为可疑（默认3.8，比默认更严格）
            frequency_threshold: 频率阈值（查询/分钟），高于此值视为可疑（默认15，更严格）
            min_query_threshold: 最低查询数门槛，低于此数不判断异常（默认2）
            printable_char_ratio: 可打印字符比例阈值（默认0.7，70%以上可打印字符）
            required_anomaly_indicators: 需要同时触发的异常指标数量（默认2，更严格）
        """
        self.entropy_threshold = entropy_threshold
        self.frequency_threshold = frequency_threshold
        self.min_query_threshold = min_query_threshold
        self.printable_char_ratio = printable_char_ratio
        self.required_anomaly_indicators = required_anomaly_indicators
        
        self.dns_queries = []
        self.domain_sessions = defaultdict(list)
        self.analysis_results = {}
    
    @staticmethod
    def calculate_entropy(text: str) -> float:
        """
        计算字符串的香农熵值
        
        熵值越高表示字符串越随机，可能是编码后的数据
        普通英文文本熵值通常在3-4之间
        随机数据或加密数据熵值通常在5-6之间
        
        参数:
            text: 输入字符串
            
        返回:
            熵值 (0.0 - log2(字符集大小))
        """
        if not text:
            return 0.0
        
        text_len = len(text)
        if text_len == 0:
            return 0.0
        
        # 统计字符频率
        char_counts = Counter(text)
        
        # 计算熵值
        entropy = 0.0
        for count in char_counts.values():
            probability = count / text_len
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    @staticmethod
    def extract_subdomains(domain: str) -> List[str]:
        """
        从域名中提取所有子域名部分
        
        例如: "a.b.c.example.com" -> ["a.b.c", "a.b", "a"]
        
        参数:
            domain: 完整域名
            
        返回:
            子域名列表
        """
        parts = domain.rstrip('.').split('.')
        
        if len(parts) < 2:
            return []
        
        # 提取所有可能的子域名组合
        subdomains = []
        for i in range(1, len(parts) - 1):
            subdomain = '.'.join(parts[:-i])
            subdomains.append(subdomain)
        
        return subdomains
    
    @staticmethod
    def get_primary_subdomain(domain: str) -> str:
        """
        获取最可能包含隧道数据的子域名部分
        通常是最长的子域名部分
        
        参数:
            domain: 完整域名
            
        返回:
            主要子域名
        """
        parts = domain.rstrip('.').split('.')
        
        if len(parts) < 3:
            return domain.rstrip('.')
        
        # 通常隧道数据会在最前面的子域名中
        # 例如: data123.encoded.tunnel.example.com -> data123.encoded.tunnel
        # 或者: data123.encoded.tunnel.example.com -> data123.encoded
        # 我们返回最长的子域名部分（不包含顶级域名和二级域名）
        
        # 检查所有部分，找到最长的部分
        max_len_part = max(parts[:-2], key=len) if len(parts) > 2 else parts[0]
        
        # 或者返回所有子域名部分的组合
        return '.'.join(parts[:-2])
    
    def load_pcap(self, pcap_path: str) -> int:
        """
        从pcap文件中加载DNS查询
        
        参数:
            pcap_path: pcap文件路径
            
        返回:
            加载的DNS查询数量
        """
        if not HAS_SCAPY:
            raise ImportError("请安装scapy: pip install scapy")
        
        print(f"正在加载pcap文件: {pcap_path}")
        
        packets = rdpcap(pcap_path)
        query_count = 0
        
        for packet in packets:
            if DNS in packet and DNSQR in packet:
                dns_layer = packet[DNS]
                
                # 只处理查询报文 (qr=0 表示查询)
                if dns_layer.qr == 0:
                    try:
                        # 提取查询域名
                        qname = dns_layer[DNSQR].qname.decode('utf-8', errors='ignore')
                        
                        # 提取源IP和时间戳
                        src_ip = packet[IP].src if IP in packet else "unknown"
                        timestamp = packet.time if hasattr(packet, 'time') else 0
                        
                        query_info = {
                            'qname': qname,
                            'src_ip': src_ip,
                            'timestamp': float(timestamp),
                            'qtype': dns_layer[DNSQR].qtype,
                            'qclass': dns_layer[DNSQR].qclass,
                            'packet_index': query_count
                        }
                        
                        self.dns_queries.append(query_info)
                        
                        # 按域名分组
                        domain_key = self._get_domain_key(qname)
                        self.domain_sessions[domain_key].append(query_info)
                        
                        query_count += 1
                        
                    except Exception as e:
                        continue
        
        print(f"成功加载 {query_count} 个DNS查询")
        return query_count
    
    def _get_domain_key(self, qname: str) -> str:
        """
        从查询名中提取用于分组的域名键
        通常是二级域名 + 顶级域名
        
        例如: "a.b.c.example.com" -> "example.com"
        """
        parts = qname.rstrip('.').split('.')
        
        if len(parts) < 2:
            return qname.rstrip('.')
        
        # 返回最后两个部分（二级域名 + 顶级域名）
        return '.'.join(parts[-2:])
    
    def analyze_subdomain_entropy(self) -> Dict[str, Dict]:
        """
        分析所有子域名的熵值
        
        返回:
            按域名分组的熵值分析结果
        """
        print("\n正在分析子域名熵值...")
        
        entropy_results = {}
        
        for domain_key, queries in self.domain_sessions.items():
            subdomain_entropies = []
            all_subdomains = []
            
            for query in queries:
                qname = query['qname']
                subdomains = self.extract_subdomains(qname)
                primary_subdomain = self.get_primary_subdomain(qname)
                
                all_subdomains.append(primary_subdomain)
                
                if primary_subdomain and len(primary_subdomain) > 0:
                    entropy = self.calculate_entropy(primary_subdomain)
                    subdomain_entropies.append({
                        'subdomain': primary_subdomain,
                        'full_domain': qname,
                        'entropy': entropy,
                        'length': len(primary_subdomain),
                        'timestamp': query['timestamp']
                    })
            
            if subdomain_entropies:
                # 计算统计信息
                entropies = [e['entropy'] for e in subdomain_entropies]
                avg_entropy = sum(entropies) / len(entropies)
                max_entropy = max(entropies)
                min_entropy = min(entropies)
                
                # 统计高于阈值的数量
                high_entropy_count = sum(1 for e in entropies if e > self.entropy_threshold)
                high_entropy_ratio = high_entropy_count / len(entropies) if entropies else 0
                
                # 计算长度分布
                lengths = [e['length'] for e in subdomain_entropies]
                avg_length = sum(lengths) / len(lengths)
                max_length = max(lengths)
                
                # 熵值异常需要满足查询量门槛
                # 1. 平均熵值超过阈值 且 查询数 >= min_query_threshold
                # 2. 或者高熵查询比例超过50% 且 高熵查询数 >= min_query_threshold
                is_suspicious_entropy = False
                total_queries = len(queries)
                
                if total_queries >= self.min_query_threshold:
                    # 多个查询时，平均熵值高或高熵比例高都可疑
                    if avg_entropy > self.entropy_threshold or high_entropy_ratio > 0.5:
                        is_suspicious_entropy = True
                else:
                    # 单查询时，需要熵值显著高于阈值（更严格）
                    # 单查询的高熵可能是巧合，所以需要更高的阈值
                    if max_entropy > self.entropy_threshold + 0.5:  # 单查询时要求更高
                        is_suspicious_entropy = True
                
                entropy_results[domain_key] = {
                    'subdomain_entropies': subdomain_entropies,
                    'all_subdomains': all_subdomains,
                    'stats': {
                        'avg_entropy': avg_entropy,
                        'max_entropy': max_entropy,
                        'min_entropy': min_entropy,
                        'high_entropy_count': high_entropy_count,
                        'high_entropy_ratio': high_entropy_ratio,
                        'avg_length': avg_length,
                        'max_length': max_length,
                        'total_queries': total_queries
                    },
                    'suspicious': is_suspicious_entropy,
                    'suspicious_reason': '高熵值' if is_suspicious_entropy else None
                }
        
        return entropy_results
    
    def analyze_length_distribution(self) -> Dict[str, Dict]:
        """
        分析子域名长度分布
        
        隧道数据通常有以下特征：
        1. 子域名长度固定（如32、63等）
        2. 长度接近DNS标签最大限制（63字符）
        3. 多个查询具有相同的长度模式
        
        返回:
            长度分布分析结果
        """
        print("\n正在分析子域名长度分布...")
        
        length_results = {}
        
        for domain_key, queries in self.domain_sessions.items():
            length_counter = Counter()
            all_lengths = []
            subdomain_info = []
            
            for query in queries:
                qname = query['qname']
                primary_subdomain = self.get_primary_subdomain(qname)
                
                if primary_subdomain:
                    # 分析每个标签的长度
                    parts = primary_subdomain.split('.')
                    for part in parts:
                        part_len = len(part)
                        if part_len > 0:
                            length_counter[part_len] += 1
                            all_lengths.append(part_len)
                    
                    subdomain_info.append({
                        'subdomain': primary_subdomain,
                        'full_domain': qname,
                        'part_lengths': [len(p) for p in parts],
                        'total_length': len(primary_subdomain),
                        'timestamp': query['timestamp']
                    })
            
            if length_counter:
                # 计算统计信息
                avg_length = sum(all_lengths) / len(all_lengths)
                max_length = max(all_lengths)
                total_queries = len(queries)
                
                # 检查是否有固定长度模式
                most_common = length_counter.most_common(5)
                
                # 计算长度的方差（固定长度的方差小）
                # 单查询时方差无意义，设置为None或一个特殊值
                variance = None
                if len(all_lengths) > 1:
                    mean = avg_length
                    variance = sum((l - mean) ** 2 for l in all_lengths) / len(all_lengths)
                
                # 检查是否有接近63字符的标签（DNS最大标签长度）
                near_max_count = sum(1 for l in all_lengths if l >= 50)
                near_max_ratio = near_max_count / len(all_lengths) if all_lengths else 0
                
                # 长度分布异常需要满足查询量门槛
                # 1. 多个查询时：方差小 或 近最大长度比例高
                # 2. 单查询时：只检查近最大长度比例，不计算方差
                is_suspicious_length = False
                suspicious_reason = None
                
                if total_queries >= self.min_query_threshold:
                    # 多个查询时
                    # 方差有意义时才检查固定长度模式
                    if variance is not None and variance < 5.0 and len(all_lengths) > 3:
                        is_suspicious_length = True
                        suspicious_reason = '固定长度模式'
                    if near_max_ratio > 0.3:
                        is_suspicious_length = True
                        suspicious_reason = '接近最大长度标签' if suspicious_reason is None else suspicious_reason + ' + 接近最大长度标签'
                else:
                    # 单查询时，不计算方差，只检查是否有接近最大长度的标签
                    # 单查询时方差无意义，不应该用来判断异常
                    if near_max_ratio == 1.0 and near_max_count >= 1:
                        is_suspicious_length = True
                        suspicious_reason = '单查询多标签接近最大长度'
                
                # 准备stats字典，单查询时方差为None
                stats_dict = {
                    'avg_length': avg_length,
                    'max_length': max_length,
                    'near_max_count': near_max_count,
                    'near_max_ratio': near_max_ratio,
                    'total_queries': total_queries
                }
                if variance is not None:
                    stats_dict['variance'] = variance
                else:
                    stats_dict['variance'] = 'N/A (单查询)'
                
                length_results[domain_key] = {
                    'length_distribution': dict(length_counter),
                    'most_common_lengths': most_common,
                    'subdomain_info': subdomain_info,
                    'stats': stats_dict,
                    'suspicious': is_suspicious_length,
                    'suspicious_reason': suspicious_reason
                }
        
        return length_results
    
    def analyze_query_frequency(self) -> Dict[str, Dict]:
        """
        分析DNS查询频率
        
        隧道通信通常具有以下特征：
        1. 短时间内大量查询同一域名
        2. 查询间隔固定或有规律
        3. 同一源IP发送大量查询
        
        返回:
            查询频率分析结果
        """
        print("\n正在分析查询频率...")
        
        frequency_results = {}
        
        for domain_key, queries in self.domain_sessions.items():
            if len(queries) < 2:
                continue
            
            # 按时间排序
            sorted_queries = sorted(queries, key=lambda x: x['timestamp'])
            
            # 计算时间间隔
            intervals = []
            for i in range(1, len(sorted_queries)):
                interval = sorted_queries[i]['timestamp'] - sorted_queries[i-1]['timestamp']
                intervals.append(interval)
            
            # 按源IP分组统计
            src_ip_counts = Counter(q['src_ip'] for q in queries)
            
            # 计算时间范围（秒）
            if sorted_queries:
                time_span = sorted_queries[-1]['timestamp'] - sorted_queries[0]['timestamp']
                if time_span > 0:
                    queries_per_second = len(queries) / time_span
                    queries_per_minute = queries_per_second * 60
                else:
                    queries_per_second = 0
                    queries_per_minute = 0
            else:
                queries_per_second = 0
                queries_per_minute = 0
            
            # 计算间隔统计
            if intervals:
                avg_interval = sum(intervals) / len(intervals)
                min_interval = min(intervals)
                max_interval = max(intervals)
                
                # 计算间隔方差（固定间隔的方差小）
                variance = 0.0
                if len(intervals) > 1:
                    mean = avg_interval
                    variance = sum((i - mean) ** 2 for i in intervals) / len(intervals)
            else:
                avg_interval = 0
                min_interval = 0
                max_interval = 0
                variance = 0
            
            total_queries = len(queries)
            
            # 频率异常需要满足查询量门槛
            is_suspicious_frequency = False
            suspicious_reason = None
            
            if total_queries >= self.min_query_threshold:
                if queries_per_minute > self.frequency_threshold:
                    is_suspicious_frequency = True
                    suspicious_reason = '高查询频率'
                if variance < 0.5 and len(intervals) > 3:
                    is_suspicious_frequency = True
                    if suspicious_reason:
                        suspicious_reason += ' + 固定查询间隔'
                    else:
                        suspicious_reason = '固定查询间隔'
            
            frequency_results[domain_key] = {
                'time_span_seconds': time_span if sorted_queries else 0,
                'queries_per_second': queries_per_second,
                'queries_per_minute': queries_per_minute,
                'intervals': intervals,
                'source_ip_distribution': dict(src_ip_counts),
                'stats': {
                    'avg_interval_seconds': avg_interval,
                    'min_interval_seconds': min_interval,
                    'max_interval_seconds': max_interval,
                    'interval_variance': variance,
                    'total_queries': total_queries,
                    'unique_source_ips': len(src_ip_counts)
                },
                'suspicious': is_suspicious_frequency,
                'suspicious_reason': suspicious_reason
            }
        
        return frequency_results
    
    def identify_anomalous_sessions(self, entropy_results: Dict, 
                                     length_results: Dict, 
                                     frequency_results: Dict) -> Dict[str, Dict]:
        """
        识别异常会话
        
        综合熵值、长度分布和频率分析结果，识别潜在的DNS隧道会话
        关键改进：要求多个异常指标同时触发才判定为真正的异常
        
        参数:
            entropy_results: 熵值分析结果
            length_results: 长度分布分析结果
            frequency_results: 频率分析结果
            
        返回:
            异常会话分析结果
        """
        print("\n正在识别异常会话...")
        
        anomalous_sessions = {}
        
        # 获取所有域名
        all_domains = set()
        all_domains.update(entropy_results.keys())
        all_domains.update(length_results.keys())
        all_domains.update(frequency_results.keys())
        
        for domain in all_domains:
            entropy_data = entropy_results.get(domain, {})
            length_data = length_results.get(domain, {})
            frequency_data = frequency_results.get(domain, {})
            
            # 统计触发的异常指标数量
            anomaly_indicators = 0
            suspicion_score = 0.0
            suspicion_reasons = []
            
            # 检查熵值指标
            has_entropy_anomaly = entropy_data.get('suspicious', False)
            if has_entropy_anomaly:
                anomaly_indicators += 1
                stats = entropy_data.get('stats', {})
                # 计算熵值贡献分
                score = stats.get('high_entropy_ratio', 0) * 3.0
                if stats.get('avg_entropy', 0) > self.entropy_threshold:
                    score += 1.0
                suspicion_score += score
                
                reason = entropy_data.get('suspicious_reason', '高熵值')
                suspicion_reasons.append(
                    f"{reason} (平均: {stats.get('avg_entropy', 0):.2f}, 高熵比例: {stats.get('high_entropy_ratio', 0)*100:.1f}%)"
                )
            
            # 检查长度分布指标
            has_length_anomaly = length_data.get('suspicious', False)
            if has_length_anomaly:
                anomaly_indicators += 1
                stats = length_data.get('stats', {})
                # 计算长度分布贡献分
                score = 0.0
                if stats.get('variance', 100) < 5.0:
                    score += 2.0
                if stats.get('near_max_ratio', 0) > 0.3:
                    score += 1.5
                suspicion_score += score
                
                reason = length_data.get('suspicious_reason', '异常长度分布')
                suspicion_reasons.append(
                    f"{reason} (方差: {stats.get('variance', 0):.2f}, 近最大长度比例: {stats.get('near_max_ratio', 0)*100:.1f}%)"
                )
            
            # 检查频率指标
            has_frequency_anomaly = frequency_data.get('suspicious', False)
            if has_frequency_anomaly:
                anomaly_indicators += 1
                stats = frequency_data.get('stats', {})
                # 计算频率贡献分
                score = 0.0
                if frequency_data.get('queries_per_minute', 0) > self.frequency_threshold:
                    score += 2.0
                if stats.get('interval_variance', 100) < 0.5:
                    score += 1.5
                suspicion_score += score
                
                reason = frequency_data.get('suspicious_reason', '异常查询频率')
                suspicion_reasons.append(
                    f"{reason} ({frequency_data.get('queries_per_minute', 0):.1f} 查询/分钟)"
                )
            
            # 关键改进：要求多个异常指标同时触发才判定为真正的异常
            is_anomalous = False
            
            # 获取查询数
            total_queries = 0
            if entropy_data.get('stats'):
                total_queries = entropy_data['stats'].get('total_queries', 0)
            elif length_data.get('stats'):
                total_queries = length_data['stats'].get('total_queries', 0)
            
            # 严格的判定逻辑：
            # 1. 必须至少需要 required_anomaly_indicators 个指标同时异常
            # 2. 或者 熵值 + 长度分布 同时异常（这两个组合是DNS隧道最典型的特征）
            # 3. 单个指标异常即使查询数多也不视为异常（避免误报）
            
            # 最严格的模式：必须多个指标同时异常
            if anomaly_indicators >= self.required_anomaly_indicators:
                is_anomalous = True
            elif has_entropy_anomaly and has_length_anomaly:
                # 熵值 + 长度分布同时异常是DNS隧道的典型特征
                # 即使只有2个指标，也视为异常
                is_anomalous = True
            
            # 记录所有有分析数据的域名（即使不是异常）
            if entropy_data or length_data or frequency_data:
                anomalous_sessions[domain] = {
                    'domain': domain,
                    'suspicion_score': suspicion_score,
                    'suspicion_reasons': suspicion_reasons,
                    'anomaly_indicator_count': anomaly_indicators,
                    'is_anomalous': is_anomalous,
                    'entropy_analysis': entropy_data,
                    'length_analysis': length_data,
                    'frequency_analysis': frequency_data,
                    'queries': self.domain_sessions.get(domain, [])
                }
        
        # 按可疑分数排序
        anomalous_sessions = dict(sorted(
            anomalous_sessions.items(),
            key=lambda x: x[1]['suspicion_score'],
            reverse=True
        ))
        
        return anomalous_sessions
    
    def _contains_readable_content(self, text: str) -> bool:
        """
        检查文本是否包含可读内容
        
        参数:
            text: 输入文本
            
        返回:
            是否包含可读内容
        """
        if not text or len(text) < 4:
            return False
        
        # 检查可打印字符比例
        printable_ratio = self._calculate_printable_ratio(text)
        if printable_ratio < self.printable_char_ratio:
            return False
        
        # 检查是否包含常见的可读字符模式
        # 1. 中文字符范围
        has_chinese = any('\u4e00' <= c <= '\u9fff' for c in text)
        
        # 2. 常见英文单词（至少2个连续的小写字母）
        has_english = bool(re.search(r'[a-z]{2,}', text))
        
        # 3. 常见符号（空格、标点等）
        common_symbols = set(' .,!?@#$%^&*()_+-=[]{}|;:<>/\'\"')
        has_common_symbols = any(c in common_symbols for c in text)
        
        # 4. 数字
        has_digits = any(c.isdigit() for c in text)
        
        # 可读内容判定：
        # - 有中文字符，且可打印比例高
        # - 或者有英文单词，且可打印比例高
        # - 或者有常见符号组合
        
        if has_chinese and printable_ratio >= 0.8:
            return True
        
        if has_english and printable_ratio >= 0.85:
            # 额外检查：是否有常见的英文单词片段
            common_words = ['the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'can', 'had', 'her', 'was', 'one', 'our', 'out', 'day', 'get', 'has', 'him', 'his', 'how', 'its', 'may', 'new', 'now', 'old', 'see', 'two', 'way', 'who', 'boy', 'did', 'own', 'say', 'she', 'too', 'use', 'secret', 'message', 'data', 'tunnel', 'dns', 'http', 'test']
            text_lower = text.lower()
            if any(word in text_lower for word in common_words):
                return True
            
            # 或者有足够多的字母字符
            letter_count = sum(1 for c in text if c.isalpha())
            if letter_count >= 10 and letter_count / len(text) >= 0.5:
                return True
        
        # 检查是否有连续的可读符号
        if has_common_symbols and has_digits and printable_ratio >= 0.9:
            return True
        
        return False
    
    def extract_tunnel_data(self, anomalous_sessions: Dict[str, Dict]) -> Dict[str, Dict]:
        """
        尝试从异常会话中提取隧道传输的原始数据
        
        关键改进：
        1. 只对真正的异常会话（is_anomalous=True）进行解码
        2. 使用更严格的可读内容验证
        3. 移除重复的解码尝试
        
        参数:
            anomalous_sessions: 异常会话分析结果
            
        返回:
            提取的数据结果
        """
        print("\n正在尝试还原隧道数据...")
        
        extracted_data = {}
        
        for domain, session in anomalous_sessions.items():
            # 关键改进：只对真正的异常会话进行解码
            if not session.get('is_anomalous', False):
                continue
            
            queries = session.get('queries', [])
            if not queries:
                continue
            
            # 按时间排序
            sorted_queries = sorted(queries, key=lambda x: x['timestamp'])
            
            # 提取所有子域名部分
            all_subdomains = []
            for query in sorted_queries:
                qname = query['qname']
                primary_subdomain = self.get_primary_subdomain(qname)
                if primary_subdomain:
                    # 拆分并添加所有部分
                    parts = primary_subdomain.split('.')
                    all_subdomains.extend(parts)
            
            if not all_subdomains:
                continue
            
            # 尝试不同的解码方式
            # 注意：base64url 已经在 _try_base64_decode 中处理，不需要单独尝试
            decoding_attempts = {
                'base64': self._try_base64_decode,
                'hex': self._try_hex_decode,
                'base32': self._try_base32_decode,
            }
            
            decoded_results = {}
            seen_results = set()  # 用于去重
            
            # 尝试不同的组合方式
            # 方式1: 连接所有子域名部分
            combined_all = ''.join(all_subdomains)
            
            # 方式2: 按查询顺序连接每个查询的子域名
            combined_per_query = []
            for query in sorted_queries:
                qname = query['qname']
                primary_subdomain = self.get_primary_subdomain(qname)
                if primary_subdomain:
                    # 移除点号
                    combined_per_query.append(primary_subdomain.replace('.', ''))
            combined_query_order = ''.join(combined_per_query)
            
            # 尝试解码
            for decode_name, decode_func in decoding_attempts.items():
                # 尝试不同的组合
                for comb_name, combined in [('all_parts', combined_all), ('query_order', combined_query_order)]:
                    result = decode_func(combined)
                    if result:
                        # 关键改进：额外验证可读内容
                        if not self._contains_readable_content(result):
                            continue
                        
                        # 去重：避免相同的结果被多次记录
                        result_hash = (decode_name, result[:100])  # 用前100字符去重
                        if result_hash in seen_results:
                            continue
                        seen_results.add(result_hash)
                        
                        key = f"{decode_name}_{comb_name}"
                        decoded_results[key] = {
                            'decoding_method': decode_name,
                            'combination_method': comb_name,
                            'decoded_data': result,
                            'original_subdomains': all_subdomains[:10],  # 只保存前10个
                            'subdomain_count': len(all_subdomains),
                            'printable_ratio': self._calculate_printable_ratio(result)
                        }
            
            if decoded_results:
                extracted_data[domain] = {
                    'domain': domain,
                    'suspicion_score': session.get('suspicion_score', 0),
                    'subdomain_sequence': all_subdomains,
                    'subdomain_count': len(all_subdomains),
                    'decoded_results': decoded_results,
                    'query_count': len(sorted_queries)
                }
        
        return extracted_data
    
    def _calculate_printable_ratio(self, text: str) -> float:
        """
        计算文本中可打印字符的比例
        
        参数:
            text: 输入文本
            
        返回:
            可打印字符比例 (0.0 - 1.0)
        """
        if not text:
            return 0.0
        
        printable_count = sum(1 for c in text if c.isprintable() or c in '\n\r\t ')
        return printable_count / len(text)
    
    def _clean_utf8_string(self, decoded_bytes: bytes) -> Optional[str]:
        """
        清理UTF-8解码的字符串，处理末尾可能的多余字节
        
        参数:
            decoded_bytes: 解码后的字节
            
        返回:
            清理后的字符串，如果无效则返回None
        """
        try:
            # 首先尝试完整解码
            result = decoded_bytes.decode('utf-8')
            
            # 检查可打印字符比例
            ratio = self._calculate_printable_ratio(result)
            if ratio >= self.printable_char_ratio:
                # 清理不可打印字符
                cleaned = ''.join(c for c in result if c.isprintable() or c in '\n\r\t ')
                if len(cleaned) > 0:
                    return cleaned
            
            # 如果比例不够，尝试移除末尾可能的无效字节
            # Base64填充问题可能导致末尾有1-2个多余字节
            for trim_bytes in range(1, min(4, len(decoded_bytes))):
                try:
                    trimmed = decoded_bytes[:-trim_bytes]
                    result = trimmed.decode('utf-8')
                    ratio = self._calculate_printable_ratio(result)
                    if ratio >= self.printable_char_ratio:
                        cleaned = ''.join(c for c in result if c.isprintable() or c in '\n\r\t ')
                        if len(cleaned) > 0:
                            return cleaned
                except (UnicodeDecodeError, UnicodeError):
                    continue
            
            return None
            
        except (UnicodeDecodeError, UnicodeError):
            # 如果完整解码失败，尝试逐字节清理
            # 使用error='ignore'但更严格地验证
            result = decoded_bytes.decode('utf-8', errors='ignore')
            
            # 检查可打印字符比例
            ratio = self._calculate_printable_ratio(result)
            if ratio >= self.printable_char_ratio:
                cleaned = ''.join(c for c in result if c.isprintable() or c in '\n\r\t ')
                if len(cleaned) > 0:
                    return cleaned
            
            return None
    
    def _is_valid_base64_char(self, c: str) -> bool:
        """检查字符是否是有效的Base64字符"""
        valid_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_')
        return c in valid_chars
    
    def _try_base64_decode(self, data: str) -> Optional[str]:
        """
        尝试Base64解码 - 改进版
        
        改进：
        1. 严格的Base64字符验证
        2. 可打印字符比例过滤
        3. 处理末尾多余字节问题
        """
        # 首先过滤掉非Base64字符（可能是隧道域名的一部分）
        # 这可以处理类似 "encoded_data.data" 中的 "data" 问题
        filtered_data = ''.join(c for c in data if self._is_valid_base64_char(c))
        
        # 如果过滤后数据太短，可能不是有效的Base64
        if len(filtered_data) < 4:
            return None
        
        # 尝试不同的变体
        for variant in [
            filtered_data,
            filtered_data.replace('-', '+').replace('_', '/'),  # URL安全的Base64
        ]:
            # 移除填充字符以便计算
            variant_no_pad = variant.rstrip('=')
            
            # 尝试不同的填充方式
            # 由于DNS隧道可能会省略填充，我们需要尝试多种可能
            for padding_needed in range(4):
                if padding_needed == 0:
                    padded = variant_no_pad
                else:
                    padded = variant_no_pad + '=' * padding_needed
                
                # 确保长度是4的倍数
                if len(padded) % 4 != 0:
                    continue
                
                try:
                    # 使用strict模式解码，这样可以检测无效的Base64
                    decoded = base64.b64decode(padded, validate=True)
                    
                    # 清理并验证UTF-8字符串
                    result = self._clean_utf8_string(decoded)
                    if result:
                        return result
                        
                except (binascii.Error, UnicodeDecodeError, UnicodeError):
                    continue
                
                # 如果strict模式失败，尝试非strict模式
                try:
                    decoded = base64.b64decode(padded)
                    result = self._clean_utf8_string(decoded)
                    if result:
                        return result
                except (binascii.Error, UnicodeDecodeError, UnicodeError):
                    continue
        
        return None
    
    def _try_hex_decode(self, data: str) -> Optional[str]:
        """尝试Hex解码 - 改进版"""
        # 检查是否只包含Hex字符
        hex_chars = set('0123456789abcdefABCDEF')
        if not all(c in hex_chars for c in data):
            return None
        
        # 确保长度是偶数
        if len(data) % 2 != 0:
            data = data[:-1]
        
        if len(data) < 2:
            return None
        
        try:
            decoded = bytes.fromhex(data)
            # 使用统一的清理和验证函数
            result = self._clean_utf8_string(decoded)
            if result:
                return result
        except (ValueError, UnicodeDecodeError):
            pass
        
        return None
    
    def _try_base32_decode(self, data: str) -> Optional[str]:
        """尝试Base32解码 - 改进版"""
        # Base32字符集: A-Z, 2-7, =
        # 过滤有效字符
        valid_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=')
        filtered = ''.join(c for c in data.upper() if c in valid_chars)
        
        if len(filtered) < 8:
            return None
        
        # 尝试不同的填充方式
        for padding_needed in range(8):
            if padding_needed == 0:
                padded = filtered.rstrip('=')
            else:
                padded = filtered.rstrip('=') + '=' * padding_needed
            
            # 确保长度是8的倍数
            if len(padded) % 8 != 0:
                continue
            
            try:
                decoded = base64.b32decode(padded)
                result = self._clean_utf8_string(decoded)
                if result:
                    return result
            except (binascii.Error, UnicodeDecodeError, UnicodeError):
                continue
        
        return None
    
    def _try_base64url_decode(self, data: str) -> Optional[str]:
        """
        尝试URL安全的Base64解码
        注意：这个函数现在主要是为了向后兼容
        实际上 _try_base64_decode 已经处理了URL安全的变体
        """
        # 替换URL安全字符
        processed = data.replace('-', '+').replace('_', '/')
        
        # 委托给 _try_base64_decode（它有更完善的处理）
        return self._try_base64_decode(processed)
    
    def run_analysis(self, pcap_path: str) -> Dict:
        """
        执行完整的分析流程
        
        参数:
            pcap_path: pcap文件路径
            
        返回:
            完整的分析结果
        """
        # 加载pcap
        query_count = self.load_pcap(pcap_path)
        
        if query_count == 0:
            print("警告: 未找到任何DNS查询")
            return {}
        
        # 执行各项分析
        entropy_results = self.analyze_subdomain_entropy()
        length_results = self.analyze_length_distribution()
        frequency_results = self.analyze_query_frequency()
        
        # 识别异常会话
        anomalous_sessions = self.identify_anomalous_sessions(
            entropy_results, length_results, frequency_results
        )
        
        # 提取隧道数据
        tunnel_data = self.extract_tunnel_data(anomalous_sessions)
        
        # 汇总结果
        self.analysis_results = {
            'analysis_time': datetime.now().isoformat(),
            'pcap_file': pcap_path,
            'total_dns_queries': query_count,
            'unique_domains': len(self.domain_sessions),
            'thresholds': {
                'entropy_threshold': self.entropy_threshold,
                'frequency_threshold': self.frequency_threshold,
                'min_query_threshold': self.min_query_threshold,
                'printable_char_ratio': self.printable_char_ratio,
                'required_anomaly_indicators': self.required_anomaly_indicators
            },
            'entropy_analysis': entropy_results,
            'length_analysis': length_results,
            'frequency_analysis': frequency_results,
            'anomalous_sessions': anomalous_sessions,
            'extracted_tunnel_data': tunnel_data
        }
        
        return self.analysis_results
    
    def save_results(self, output_path: str):
        """
        保存分析结果到JSON文件
        
        参数:
            output_path: 输出文件路径
        """
        if not self.analysis_results:
            print("警告: 没有可保存的分析结果")
            return
        
        # 为了JSON序列化，移除不能序列化的对象
        serializable = self._make_serializable(self.analysis_results)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(serializable, f, indent=2, ensure_ascii=False)
        
        print(f"\n分析结果已保存到: {output_path}")
    
    def _make_serializable(self, obj):
        """将对象转换为可JSON序列化的格式"""
        if isinstance(obj, dict):
            return {k: self._make_serializable(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._make_serializable(v) for v in obj]
        elif isinstance(obj, tuple):
            return tuple(self._make_serializable(v) for v in obj)
        elif isinstance(obj, (int, float, str, bool, type(None))):
            return obj
        elif isinstance(obj, Counter):
            return dict(obj)
        else:
            return str(obj)
    
    def print_summary(self):
        """打印分析摘要"""
        if not self.analysis_results:
            print("没有可显示的分析结果")
            return
        
        results = self.analysis_results
        
        print("\n" + "="*80)
        print("DNS隧道分析报告")
        print("="*80)
        
        print(f"\n分析时间: {results['analysis_time']}")
        print(f"PCAP文件: {results['pcap_file']}")
        print(f"总DNS查询数: {results['total_dns_queries']}")
        print(f"唯一域名数: {results['unique_domains']}")
        print(f"\n分析阈值:")
        print(f"  熵值阈值: {results['thresholds']['entropy_threshold']}")
        print(f"  频率阈值: {results['thresholds']['frequency_threshold']} 查询/分钟")
        print(f"  最低查询数门槛: {results['thresholds']['min_query_threshold']}")
        print(f"  可打印字符比例阈值: {results['thresholds']['printable_char_ratio'] * 100:.0f}%")
        print(f"  需要的异常指标数: {results['thresholds']['required_anomaly_indicators']}")
        
        # 异常会话摘要
        anomalous = results.get('anomalous_sessions', {})
        if anomalous:
            print(f"\n{'='*80}")
            print("检测到的异常会话")
            print("="*80)
            
            for domain, session in anomalous.items():
                if not session.get('is_anomalous', False):
                    continue
                
                score = session.get('suspicion_score', 0)
                reasons = session.get('suspicion_reasons', [])
                
                print(f"\n域名: {domain}")
                print(f"  可疑分数: {score:.1f}")
                print(f"  可疑原因:")
                for reason in reasons:
                    print(f"    - {reason}")
                
                # 显示熵值统计
                entropy = session.get('entropy_analysis', {}).get('stats', {})
                if entropy:
                    print(f"  熵值统计:")
                    print(f"    平均熵值: {entropy.get('avg_entropy', 0):.2f}")
                    print(f"    高熵查询: {entropy.get('high_entropy_count', 0)}/{entropy.get('total_queries', 0)} ({entropy.get('high_entropy_ratio', 0)*100:.1f}%)")
                
                # 显示频率统计
                frequency = session.get('frequency_analysis', {})
                if frequency:
                    print(f"  查询频率: {frequency.get('queries_per_minute', 0):.1f} 查询/分钟")
        
        # 提取的隧道数据
        tunnel_data = results.get('extracted_tunnel_data', {})
        if tunnel_data:
            print(f"\n{'='*80}")
            print("还原的隧道数据")
            print("="*80)
            
            for domain, data in tunnel_data.items():
                print(f"\n域名: {domain}")
                print(f"  可疑分数: {data.get('suspicion_score', 0):.1f}")
                print(f"  查询数量: {data.get('query_count', 0)}")
                print(f"  子域名数量: {data.get('subdomain_count', 0)}")
                
                decoded = data.get('decoded_results', {})
                if decoded:
                    print(f"  还原结果:")
                    for key, result in decoded.items():
                        method = result.get('decoding_method', 'unknown')
                        decoded_data = result.get('decoded_data', '')
                        print(f"    解码方式: {method}")
                        print(f"    还原数据: {decoded_data[:200]}{'...' if len(decoded_data) > 200 else ''}")
        
        print("\n" + "="*80)
        print("分析完成")
        print("="*80)


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='DNS隧道分析工具 - 检测和分析潜在的DNS隧道通信',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
示例用法:
  # 基本分析
  python dns_tunnel_analyzer.py -i capture.pcap -o result.json
  
  # 自定义阈值
  python dns_tunnel_analyzer.py -i capture.pcap -o result.json -e 3.8 -f 15.0
  
  # 更严格的检测（需要3个异常指标同时触发）
  python dns_tunnel_analyzer.py -i capture.pcap -o result.json --required-indicators 3
  
  # 调整可打印字符比例过滤
  python dns_tunnel_analyzer.py -i capture.pcap -o result.json --printable-ratio 0.8
        '''
    )
    
    parser.add_argument('-i', '--input', required=True,
                        help='输入的PCAP文件路径')
    parser.add_argument('-o', '--output', required=True,
                        help='输出的JSON结果文件路径')
    parser.add_argument('-e', '--entropy-threshold', type=float, default=3.8,
                        help='熵值阈值（默认: 3.8），高于此值视为可疑')
    parser.add_argument('-f', '--frequency-threshold', type=float, default=15.0,
                        help='频率阈值（默认: 15.0 查询/分钟），高于此值视为可疑')
    parser.add_argument('-m', '--min-queries', type=int, default=2,
                        help='最低查询数门槛（默认: 2），低于此数不判断异常')
    parser.add_argument('-p', '--printable-ratio', type=float, default=0.7,
                        help='可打印字符比例阈值（默认: 0.7），低于此值的解码结果被忽略')
    parser.add_argument('-r', '--required-indicators', type=int, default=2,
                        help='需要同时触发的异常指标数量（默认: 2），更严格的检测')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='显示详细分析信息')
    
    # 使用 parse_known_args 检测未知参数
    args, unknown_args = parser.parse_known_args()
    
    # 检查是否有未知参数
    if unknown_args:
        print(f"错误: 未知参数: {', '.join(unknown_args)}")
        print(f"\n使用 --help 查看可用参数")
        return 1
    
    # 检查scapy
    if not HAS_SCAPY:
        print("错误: 请安装scapy库: pip install scapy")
        return 1
    
    try:
        # 创建分析器
        analyzer = DNSTunnelAnalyzer(
            entropy_threshold=args.entropy_threshold,
            frequency_threshold=args.frequency_threshold,
            min_query_threshold=args.min_queries,
            printable_char_ratio=args.printable_ratio,
            required_anomaly_indicators=args.required_indicators
        )
        
        # 执行分析
        results = analyzer.run_analysis(args.input)
        
        if not results:
            print("分析失败: 未找到任何DNS查询")
            return 1
        
        # 打印摘要
        analyzer.print_summary()
        
        # 保存结果
        analyzer.save_results(args.output)
        
        return 0
        
    except Exception as e:
        print(f"分析过程中发生错误: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    exit(main())
